import { F_RO } from 'unkernel/web';
import type { BlockDevice } from 'unkernel/web';

export interface GuestAssets {
  getImage(name: string): Promise<Response>;
}

export interface ImageDiskOptions {
  /** SQLite-backed DO storage. When present, image bytes are cached in chunks in SQLite and are not kept resident in JS memory. */
  storage?: DurableObjectStorage;
}

const MiB = 1024 * 1024;
const minImageBytes = 4096;
const maxImageBytes = 25 * MiB;
const chunkSize = 64 * 1024;
const maxCachedChunks = 4;

function validateImageSize(size: number, name: string) {
  if (size < minImageBytes || size > maxImageBytes || size % 512 !== 0) {
    throw new Error(`Invalid guest disk size: ${name}`);
  }
}

function validateImageHeader(header: Uint8Array, name: string, totalSize?: number) {
  if (header.byteLength < minImageBytes) {throw new Error(`Invalid guest disk size: ${name}`);}
  if (totalSize !== undefined) {validateImageSize(totalSize, name);}
  const superblock = new DataView(header.buffer, header.byteOffset + 1024, 16);
  if (superblock.getUint32(0, true) !== 0xe0_f5_e1_e2) {throw new Error(`Invalid EROFS magic: ${name}`);}
  if (superblock.getUint8(12) !== 12) {
    throw new Error(`Unsupported EROFS block size ${2 ** superblock.getUint8(12)} in ${name}; rebuild with 4096-byte blocks`);
  }
}

function memoryImageDisk(bytes: Uint8Array, name: string): BlockDevice {
  validateImageHeader(bytes.subarray(0, Math.min(bytes.byteLength, minImageBytes)), name, bytes.byteLength);
  return {
    size: bytes.byteLength,
    readOnly: true,
    flags: F_RO,
    read(offset, views) {
      const length = views.reduce((n, view) => n + view.byteLength, 0);
      if (offset < 0 || offset + length > bytes.byteLength) {throw new RangeError(`Read exceeds ${name}`);}
      for (const view of views) {
        view.set(bytes.subarray(offset, offset + view.byteLength));
        offset += view.byteLength;
      }
    },
    write() {
      throw new Error("Guest image is read-only");
    },
  };
}

class StoredImageDisk implements BlockDevice {
  readonly readOnly = true;
  readonly flags = F_RO;
  readonly size: number;
  readonly #cache = new Map<number, Uint8Array>();

  private readonly sql: SqlStorage;
  private readonly name: string;
  constructor(sql: SqlStorage, name: string, size: number) {
    this.sql = sql;
    this.name = name;
    this.size = size;
  }

  #chunk(index: number): Uint8Array {
    const cached = this.#cache.get(index);
    if (cached) {
      this.#cache.delete(index);
      this.#cache.set(index, cached);
      return cached;
    }
    const [row] = this.sql.exec<{ data: ArrayBuffer }>(
      "SELECT data FROM guest_image_chunks WHERE name = ? AND chunk = ?", this.name, index,
    ).toArray();
    if (!row) {throw new Error(`Missing cached guest image chunk: ${this.name}[${index}]`);}
    const data = new Uint8Array(row.data);
    this.#cache.set(index, data);
    if (this.#cache.size > maxCachedChunks) {
      const oldest = this.#cache.keys().next().value;
      if (oldest !== undefined) {
        this.#cache.delete(oldest);
      }
    }
    return data;
  }

  read(offset: number, views: Array<Uint8Array>) {
    const length = views.reduce((n, view) => n + view.byteLength, 0);
    if (offset < 0 || offset + length > this.size) {throw new RangeError(`Read exceeds ${this.name}`);}
    for (const view of views) {
      let pos = 0;
      while (pos < view.byteLength) {
        const index = Math.floor(offset / chunkSize);
        const start = offset % chunkSize;
        const count = Math.min(chunkSize - start, view.byteLength - pos);
        view.set(this.#chunk(index).subarray(start, start + count), pos);
        pos += count;
        offset += count;
      }
    }
  }

  write() {
    throw new Error("Guest image is read-only");
  }
}

function isBytes(value: unknown): value is Uint8Array {
  return ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === "[object Uint8Array]";
}

function sha256Hex(bytes: Uint8Array<ArrayBuffer>) {
  return crypto.subtle.digest("SHA-256", bytes).then((digest) =>
    Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join(""));
}

function validateCachedImage(sql: SqlStorage, name: string, size: number, chunks: number) {
  validateImageSize(size, name);
  const expectedChunks = Math.ceil(size / chunkSize);
  if (chunks !== expectedChunks) {throw new Error(`Invalid cached guest image chunk count: ${name}`);}
  const [count] = sql.exec<{ n: number }>("SELECT count(*) AS n FROM guest_image_chunks WHERE name = ?", name).toArray();
  if (count?.n !== chunks) {throw new Error(`Incomplete cached guest image: ${name}`);}
  const [first] = sql.exec<{ data: ArrayBuffer }>(
    "SELECT data FROM guest_image_chunks WHERE name = ? AND chunk = 0", name,
  ).toArray();
  if (!first || first.data.byteLength < minImageBytes) {throw new Error(`Missing cached guest image header: ${name}`);}
  validateImageHeader(new Uint8Array(first.data), name, size);
}

function clearCachedImage(storage: DurableObjectStorage, sql: SqlStorage, name: string) {
  storage.transactionSync(() => {
    sql.exec("DELETE FROM guest_image_chunks WHERE name = ?", name);
    sql.exec("DELETE FROM guest_image_meta WHERE name = ?", name);
  });
}

function storeImageBytes(storage: DurableObjectStorage, sql: SqlStorage, name: string, version: string, bytes: Uint8Array) {
  const chunks = Math.ceil(bytes.byteLength / chunkSize);
  storage.transactionSync(() => {
    sql.exec("DELETE FROM guest_image_chunks WHERE name = ?", name);
    for (let index = 0; index < chunks; index++) {
      const start = index * chunkSize;
      const data = bytes.subarray(start, Math.min(bytes.byteLength, start + chunkSize));
      sql.exec("INSERT INTO guest_image_chunks (name, chunk, data) VALUES (?, ?, ?)", name, index, data);
    }
    sql.exec("INSERT OR REPLACE INTO guest_image_meta (name, version, size, chunks) VALUES (?, ?, ?, ?)",
      name, version, bytes.byteLength, chunks);
  });
}

async function streamStoreImage(response: Response, name: string, version: string, storage: DurableObjectStorage, expectedSize?: number) {
  const sql = storage.sql;
  if (!response.body) {throw new Error(`Guest asset ${name} has no body`);}
  clearCachedImage(storage, sql, name);
  const body: ReadableStream<unknown> = response.body;
  const reader = body.getReader();
  const header = new Uint8Array(minImageBytes);
  let headerLength = 0;
  let total = 0;
  let chunkIndex = 0;
  const buffer = new Uint8Array(chunkSize);
  let buffered = 0;
  let pending: Array<[index: number, data: Uint8Array]> = [];
  const flushPending = () => {
    if (!pending.length) {return;}
    const batch = pending;
    pending = [];
    storage.transactionSync(() => {
      for (const [index, data] of batch) {
        sql.exec("INSERT INTO guest_image_chunks (name, chunk, data) VALUES (?, ?, ?)", name, index, data);
      }
    });
  };
  const flushChunk = () => {
    if (!buffered) {return;}
    const data = buffer.slice(0, buffered);
    pending.push([chunkIndex++, data]);
    buffered = 0;
    if (pending.length >= 16) {flushPending();}
  };
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!isBytes(value)) {
        throw new Error(`Invalid guest asset stream: ${name}`);
      }
      let pos = 0;
      while (pos < value.byteLength) {
        const take = Math.min(value.byteLength - pos, chunkSize - buffered);
        if (headerLength < minImageBytes) {
          const copy = Math.min(take, minImageBytes - headerLength);
          header.set(value.subarray(pos, pos + copy), headerLength);
          headerLength += copy;
        }
        buffer.set(value.subarray(pos, pos + take), buffered);
        buffered += take;
        total += take;
        pos += take;
        if (total > maxImageBytes) {throw new Error(`Invalid guest disk size: ${name}`);}
        if (buffered === chunkSize) {flushChunk();}
      }
    }
    flushChunk();
    flushPending();
    if (total < minImageBytes || total % 512 !== 0 || (expectedSize !== undefined && total !== expectedSize)) {
      throw new Error(`Invalid guest disk size: ${name}`);
    }
    validateImageHeader(header, name, total);
    sql.exec("INSERT OR REPLACE INTO guest_image_meta (name, version, size, chunks) VALUES (?, ?, ?, ?)",
      name, version, total, chunkIndex);
    await storage.sync();
    return { size: total, chunks: chunkIndex };
  } catch (error) {
    try { clearCachedImage(storage, sql, name); } catch { /* best effort cleanup */ }
    throw error;
  } finally {
    reader.releaseLock();
  }
}

async function openStoredImage(response: Response, name: string, storage: DurableObjectStorage): Promise<BlockDevice | "retry"> {
  const sql = storage.sql;
  sql.exec("CREATE TABLE IF NOT EXISTS guest_image_meta (name TEXT PRIMARY KEY, version TEXT NOT NULL, size INTEGER NOT NULL, chunks INTEGER NOT NULL)");
  sql.exec("CREATE TABLE IF NOT EXISTS guest_image_chunks (name TEXT NOT NULL, chunk INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (name, chunk))");
  const etag = response.headers.get("etag");
  const lastModified = response.headers.get("last-modified");
  const contentLengthHeader = response.headers.get("content-length");
  const contentLength = contentLengthHeader && /^\d+$/.test(contentLengthHeader) ? Number(contentLengthHeader) : undefined;
  const validator = etag ? `etag:${etag}` : lastModified ? `lm:${lastModified}` : undefined;
  const [meta] = sql.exec<{ version: string; size: number; chunks: number }>(
    "SELECT version, size, chunks FROM guest_image_meta WHERE name = ?", name,
  ).toArray();
  if (validator && meta?.version === validator && (contentLength === undefined || meta.size === contentLength)) {
    await response.body?.cancel().catch(() => {});
    try {
      validateCachedImage(sql, name, meta.size, meta.chunks);
      return new StoredImageDisk(sql, name, meta.size);
    } catch {
      clearCachedImage(storage, sql, name);
      return "retry";
    }
  }
  if (!validator) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    validateImageHeader(bytes.subarray(0, Math.min(bytes.byteLength, minImageBytes)), name, bytes.byteLength);
    const version = `sha256:${await sha256Hex(bytes)}`;
    if (meta?.version === version && meta.size === bytes.byteLength) {
      try {
        validateCachedImage(sql, name, meta.size, meta.chunks);
        return new StoredImageDisk(sql, name, meta.size);
      } catch {
        // Fall through and rewrite the cached copy from the verified bytes.
      }
    }
    storeImageBytes(storage, sql, name, version, bytes);
    await storage.sync();
    return new StoredImageDisk(sql, name, bytes.byteLength);
  }
  const stored = await streamStoreImage(response, name, validator, storage, contentLength);
  return new StoredImageDisk(sql, name, stored.size);
}

/** Open a guest EROFS image. With DO storage, only small chunks are resident and the image is cached in SQLite. */
export async function openGuestImage(assets: GuestAssets, name: string, options: ImageDiskOptions = {}): Promise<BlockDevice> {
  const storage = options.storage;
  const sql = storage?.sql;
  for (let attempt = 0; attempt < 2; attempt++) {
    const response = await assets.getImage(name);
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new Error(`Guest asset ${name} unavailable: ${response.status}`);
    }
    if (!storage || !sql) {
      const bytes = new Uint8Array(await response.arrayBuffer());
      return memoryImageDisk(bytes, name);
    }
    const disk = await openStoredImage(response, name, storage);
    if (disk !== "retry") {return disk;}
  }
  throw new Error(`Could not validate cached guest image: ${name}`);
}
