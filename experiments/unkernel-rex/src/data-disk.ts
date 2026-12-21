import { bundledBoot, F_DISCARD, F_FLUSH, F_WRITE_ZEROES, FlushTracker, isZeroBlock, readKwsparse } from 'unkernel/web';
import type { BlockDevice, KwsparseImage } from 'unkernel/web';

const pageSize = 4096;
const zeroPage = new Uint8Array(pageSize);

// Counters for diagnostics; reset never, cheap to log.
export const dataDiskStats = {
  reads: 0, writes: 0, zeroes: 0, flushes: 0, pagesRead: 0, pagesWritten: 0,
  // Synchronous SQLite time on the Durable Object thread.
  sqlTransactions: 0, sqlReadMs: 0, sqlWriteMs: 0, maxSqlWriteMs: 0,
  // A host-side storage error becomes a guest I/O error, after which ext4
  // remounts the disk read-only. Keep the host's reason.
  errors: 0, lastError: undefined as string | undefined, lastErrorAt: undefined as number | undefined,
};

function recordDiskError(operation: string, error: unknown): never {
  const message = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
  dataDiskStats.errors++;
  dataDiskStats.lastError = `${operation}: ${message}`;
  dataDiskStats.lastErrorAt = Date.now();
  throw error;
}

interface PageStore {
  readonly size: number;
  read(page: number): Uint8Array;
  write(updates: ReadonlyArray<[page: number, data: Uint8Array | null]>): void;
  clear(from: number, to: number): void;
}

function forEachSlice(offset: number, views: Array<Uint8Array>, visit: (page: number, start: number, slice: Uint8Array) => void) {
  for (const view of views) {
    let pos = 0;
    while (pos < view.length) {
      const start = offset % pageSize;
      const length = Math.min(pageSize - start, view.length - pos);
      visit(Math.floor(offset / pageSize), start, view.subarray(pos, pos + length));
      pos += length;
      offset += length;
    }
  }
}

class PageDisk implements BlockDevice {
  readonly flags = F_FLUSH | F_DISCARD | F_WRITE_ZEROES;
  readonly blockSize = pageSize;
  readonly persistent: boolean;
  readonly #flushes = new FlushTracker();

  protected readonly store: PageStore;
  readonly size: number;
  constructor(store: PageStore, size: number, persistent: boolean) {
    this.store = store;
    this.size = size;
    this.persistent = persistent;
  }

  read(offset: number, views: Array<Uint8Array>) {
    dataDiskStats.reads++;
    forEachSlice(offset, views, (page, start, slice) => {
      dataDiskStats.pagesRead++;
      slice.set(this.store.read(page).subarray(start, start + slice.length));
    });
  }

  write(offset: number, views: Array<Uint8Array>) {
    dataDiskStats.writes++;
    const length = views.reduce((n, view) => n + view.length, 0);
    if (offset < 0 || offset + length > this.size) {throw new RangeError("Write exceeds data disk capacity");}
    const pending = new Map<number, Uint8Array | null>();
    forEachSlice(offset, views, (page, start, slice) => {
      dataDiskStats.pagesWritten++;
      let data: Uint8Array;
      if (slice.length === pageSize && start === 0) {
        data = slice.slice();
      } else {
        data = new Uint8Array(pageSize);
        const previous = pending.has(page) ? pending.get(page) : this.store.read(page);
        if (previous) {data.set(previous);}
        data.set(slice, start);
      }
      pending.set(page, isZeroBlock(data) ? null : data);
    });
    this.store.write([...pending]);
  }

  writeZeroes(offset: number, length: number) {
    dataDiskStats.zeroes++;
    if (offset < 0 || length < 0 || offset + length > this.size) {throw new RangeError("Zero range exceeds data disk capacity");}
    if (length === 0) {return;}
    const first = Math.floor(offset / pageSize);
    const last = Math.floor((offset + length - 1) / pageSize);
    const startInPage = offset % pageSize;
    const endInPage = (offset + length) % pageSize;
    if (startInPage === 0 && endInPage === 0) {
      this.store.clear(first, first + length / pageSize);
      return;
    }
    if (startInPage !== 0) {
      const end = first === last ? (endInPage === 0 ? pageSize : endInPage) : pageSize;
      this.write(first * pageSize + startInPage, [new Uint8Array(end - startInPage)]);
    }
    if (endInPage !== 0 && (last !== first || startInPage === 0)) {
      this.write(last * pageSize, [new Uint8Array(endInPage)]);
    }
    const clearFrom = first + (startInPage !== 0 ? 1 : 0);
    const clearTo = last + (endInPage === 0 ? 1 : 0);
    if (clearFrom < clearTo) {this.store.clear(clearFrom, clearTo);}
  }

  discard(offset: number, length: number) {
    this.writeZeroes(offset, length);
  }

  get flushSeq() { return this.#flushes.flushSeq; }
  whenFlushed(after: number) { return this.#flushes.whenFlushed(after); }

  // Each write is already an ordered SQLite transaction in the DO-backed
  // store. Awaiting storage.sync() on every ext4 journal flush serializes a
  // storage round trip on each metadata update (about 90 at first boot), so
  // flushes complete here; the Durable Object output gate holds replies until
  // SQLite writes are durable, which is a valid ext4 crash boundary.
  async flush() {
    dataDiskStats.flushes++;
    const seq = this.#flushes.begin();
    this.#flushes.done(seq);
  }
}

class SqlPageStore implements PageStore {
  readonly size: number;
  private readonly storage: DurableObjectStorage;
  private readonly sql: SqlStorage;
  constructor(storage: DurableObjectStorage, sql: SqlStorage, size: number) {
    this.storage = storage;
    this.sql = sql;
    this.size = size;
  }

  read(page: number): Uint8Array {
    const started = performance.now();
    let row: { data: ArrayBuffer } | undefined;
    try {
      [row] = this.sql.exec<{ data: ArrayBuffer }>("SELECT data FROM guest_disk_pages WHERE page = ?", page).toArray();
    } catch (error) {
      recordDiskError(`read page ${page}`, error);
    }
    dataDiskStats.sqlReadMs += performance.now() - started;
    return row ? new Uint8Array(row.data) : zeroPage;
  }

  write(updates: ReadonlyArray<[page: number, data: Uint8Array | null]>) {
    const started = performance.now();
    try {
      this.storage.transactionSync(() => {
        for (const [page, data] of updates) {
          if (data) {this.sql.exec("INSERT OR REPLACE INTO guest_disk_pages (page, data) VALUES (?, ?)", page, data);}
          else {this.sql.exec("DELETE FROM guest_disk_pages WHERE page = ?", page);}
        }
      });
    } catch (error) {
      recordDiskError(`write ${updates.length} pages`, error);
    }
    const elapsed = performance.now() - started;
    dataDiskStats.sqlTransactions++;
    dataDiskStats.sqlWriteMs += elapsed;
    dataDiskStats.maxSqlWriteMs = Math.max(dataDiskStats.maxSqlWriteMs, elapsed);
  }

  clear(from: number, to: number) {
    try {
      this.sql.exec("DELETE FROM guest_disk_pages WHERE page >= ? AND page < ?", from, to);
    } catch (error) {
      recordDiskError(`clear pages ${from}-${to}`, error);
    }
  }
}

class MemoryPageStore implements PageStore {
  #pages = new Map<number, Uint8Array>();
  readonly size: number;
  constructor(size: number, template: KwsparseImage) {
    this.size = size;
    for (const [i, page] of template.indices.entries()) {
      const data = template.block(i);
      if (!isZeroBlock(data)) {
        this.#pages.set(page, data.slice());
      }
    }
  }
  read(page: number): Uint8Array {
    return this.#pages.get(page) ?? zeroPage;
  }
  write(updates: ReadonlyArray<[page: number, data: Uint8Array | null]>) {
    for (const [page, data] of updates) {
      if (data) {this.#pages.set(page, data.slice());}
      else {this.#pages.delete(page);}
    }
  }
  clear(from: number, to: number) {
    for (const page of this.#pages.keys()) {
      if (page >= from && page < to) {this.#pages.delete(page);}
    }
  }
}

async function readTemplate(template: Uint8Array | KwsparseImage | undefined, kernel: WebAssembly.Module) {
  const bytes = template ?? bundledBoot(kernel).datadisk;
  if (!bytes) {throw new Error("Kernel is missing the kwdata disk template");}
  const parsed = "indices" in bytes ? bytes : await readKwsparse(bytes);
  if (parsed.blockSize !== pageSize) {throw new Error(`Unexpected kwdata template block size ${parsed.blockSize}`);}
  if (parsed.size <= 0 || parsed.size % pageSize !== 0) {throw new Error(`Invalid kwdata template size ${parsed.size}`);}
  return parsed;
}

/** Sparse ext4 data disk (LABEL=kwdata) in this Durable Object's SQLite. */
export class DataDisk extends PageDisk {
  private constructor(storage: DurableObjectStorage, size: number) {
    super(new SqlPageStore(storage, storage.sql, size), size, true);
  }

  static async open(storage: DurableObjectStorage, kernel: WebAssembly.Module) {
    const sql = storage.sql;
    if (!sql) {throw new Error("Persistent guest disk requires SQLite-backed Durable Object storage");}
    sql.exec("CREATE TABLE IF NOT EXISTS guest_disk_meta (id INTEGER PRIMARY KEY CHECK(id = 1), version INTEGER NOT NULL, size INTEGER NOT NULL)");
    const [meta] = sql.exec<{ version: number; size: number }>("SELECT version, size FROM guest_disk_meta WHERE id = 1").toArray();
    if (meta) {
      if (meta.version !== 1) {throw new Error(`Unsupported saved guest disk format ${meta.version}`);}
      return new DataDisk(storage, meta.size);
    }
    const template = await readTemplate(undefined, kernel);
    // Seed pages and the format marker in one transaction, so an interrupted
    // first boot is retried from the template rather than seen as a disk.
    storage.transactionSync(() => {
      sql.exec("CREATE TABLE IF NOT EXISTS guest_disk_pages (page INTEGER PRIMARY KEY, data BLOB NOT NULL CHECK(length(data) = 4096))");
      for (const [i, page] of template.indices.entries()) {
        const data = template.block(i);
        if (!isZeroBlock(data)) {
          sql.exec("INSERT OR REPLACE INTO guest_disk_pages (page, data) VALUES (?, ?)", page, data);
        }
      }
      sql.exec("INSERT INTO guest_disk_meta (id, version, size) VALUES (1, 1, ?)", template.size);
    });
    await storage.sync();
    return new DataDisk(storage, template.size);
  }
}

/** Ephemeral data disk for Node probes and storage-less fallback. */
export class MemoryDataDisk extends PageDisk {
  private constructor(store: MemoryPageStore, size: number) {
    super(store, size, false);
  }

  static async open(kernel: WebAssembly.Module, template?: Uint8Array | KwsparseImage) {
    const parsed = await readTemplate(template, kernel);
    return new MemoryDataDisk(new MemoryPageStore(parsed.size, parsed), parsed.size);
  }
}
