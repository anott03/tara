// Guest internet access for the unkernel-rex Workers guest.
//
// Public egress only: DNS answers and TCP destinations are restricted to
// globally routable IPv4 addresses on ports 80/443. Cloudflare destinations
// (which Worker connect() cannot reach) are terminated locally with a
// per-boot MITM CA and bridged through Worker fetch().
//
// Integration:
//   const network = await createGuestNetwork();
//   const vm = await createKernel({ ..., net: network });
//   await network.installCaCert(vm);
//   // While awaiting guest work in a live request, pump queued fetch/crypto:
//   const result = await network.pumpWhile(vm.exec(...));
//   // For long-lived streams (SSH/WebSocket), race the stream against
//   // network.needed() and call network.pump(), or keep pumpWhile around it.
//
// No static CA secret is required: createGuestNetwork() generates a fresh
// P-256 CA in memory. Install its public cert into the guest before use.

import { directBackend } from "unkernel/node";
import { NetStack } from "unkernel/web";
import type { KernelHandle, NetBackend, NetConnection, NetConnectionEvents } from "unkernel/web";
import { createCertificateIssuer, generateCaCertificate } from "./network/ca.ts";
import type { CertificateIssuer } from "./network/ca.ts";
import { HostPump } from "./network/host-pump.ts";
import { cfHttpConnection, egressStats } from "./network/http-bridge.ts";
import { containsControlOrWhitespace, isCloudflareIp, isPublicIPv4, parseIPv4 } from "./network/ip.ts";

const DEFAULT_ALLOWED_PORTS = [80, 443] as const;
const DEFAULT_MAX_CONNECTIONS = 32;
const DEFAULT_CLOUDFLARE_RAW_PROBE_MS = 400;
const DEFAULT_FETCH_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024;
export const DEFAULT_GUEST_CA_CERT_PATH = "/etc/ssl/certs/unkernel-rex-network-ca.pem";

export interface GuestNetworkOptions {
  /** Fixed CA PKCS#8 PEM (optional; otherwise a fresh CA is generated). */
  caKeyPem?: string;
  /** Fixed CA certificate PEM matching caKeyPem. */
  caCertPem?: string;
  log?: (msg: string) => void;
  /** Public TCP ports the guest may reach. Default: 80, 443. */
  allowedPorts?: ReadonlyArray<number>;
  /** Concurrent guest TCP connections cap. Default: 32. */
  maxConnections?: number;
  /** How long to try a raw socket to a Cloudflare IP before fetch bridge. Default: 400ms; 0 = bridge immediately. */
  cloudflareRawProbeMs?: number;
  /** Worker fetch timeout for bridged requests. Default: 60s. */
  fetchTimeoutMs?: number;
  /** Request body limit for bridged HTTP requests. Default: 16 MiB. */
  maxRequestBodyBytes?: number;
  /** Guest path for the CA cert written by installCaCert(). */
  caCertPath?: string;
  /** Injectable backend (mainly for tests); defaults to directBackend(). */
  backend?: NetBackend;
}

const refused: NetConnection = {
  write() { /* refused */ },
  end() { /* refused */ },
  destroy() { /* refused */ },
  pause() { /* refused */ },
  resume() { /* refused */ },
  buffered: 0,
};

function notFound(name: string) {
  return Object.assign(new Error(`DNS lookup failed for ${name}`), { code: "ENOTFOUND" });
}

function cleanLookupName(raw: string): string | null {
  const name = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!name || name.length > 253 || containsControlOrWhitespace(name) || name.includes("/") || name.includes(":")) {
    return null;
  }
  return name;
}

function runInPump<T>(io: HostPump, task: () => Promise<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    io.add(async () => {
      try {
        resolve(await task());
      } catch (error) {
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  });
}

function connectCloudflare(
  base: NetBackend,
  address: { host: string; port: number },
  events: NetConnectionEvents,
  opts: {
    io: HostPump;
    issuer: CertificateIssuer;
    log: (msg: string) => void;
    rawProbeMs: number;
    fetchTimeoutMs: number;
    maxRequestBodyBytes: number;
  },
): NetConnection {
  let selected: NetConnection | undefined;
  let destroyed = false;
  let ended = false;
  const pending: Array<Uint8Array> = [];
  let raw: NetConnection | undefined;
  let rawAssigned = false;
  let earlyRawConnect = false;
  let fallbackTimer: ReturnType<typeof setTimeout> | undefined;
  let bridging = false;

  const flush = (conn: NetConnection) => {
    for (const chunk of pending) {
      conn.write(chunk);
    }
    pending.length = 0;
    if (ended) {
      conn.end();
    }
  };

  const openBridge = (why: string) => {
    if (destroyed || selected) {
      return;
    }
    opts.log(`[egress] raw ${address.host}:${address.port} ${why}; using fetch bridge`);
    const bridge = cfHttpConnection(events, {
      tls: address.port === 443,
      fallbackHost: address.host,
      io: opts.io,
      issuer: opts.issuer,
      maxRequestBodyBytes: opts.maxRequestBodyBytes,
      fetchTimeoutMs: opts.fetchTimeoutMs,
      log: opts.log,
    });
    selected = bridge;
    const oldRaw = raw;
    raw = undefined;
    oldRaw?.destroy();
    flush(bridge);
  };

  const scheduleBridge = (why: string) => {
    if (destroyed || selected || bridging) {
      return;
    }
    bridging = true;
    if (fallbackTimer !== undefined) {
      clearTimeout(fallbackTimer);
      fallbackTimer = undefined;
    }
    opts.io.add(async () => {
      if (destroyed || selected) {
        return;
      }
      bridging = false;
      openBridge(why);
    });
  };

  const handleRawConnect = () => {
    if (destroyed || selected || bridging) {
      return;
    }
    opts.log(`[egress] raw ${address.host}:${address.port} opened`);
    if (fallbackTimer !== undefined) {
      clearTimeout(fallbackTimer);
      fallbackTimer = undefined;
    }
    selected = raw;
    if (raw) {
      flush(raw);
    }
    events.onConnect();
  };

  const rawEvents: NetConnectionEvents = {
    onConnect() {
      if (destroyed || selected || bridging) {
        return;
      }
      if (!rawAssigned) {
        earlyRawConnect = true;
        return;
      }
      handleRawConnect();
    },
    onData(data) {
      if (raw && selected === raw) {
        events.onData(data);
      }
    },
    onEnd() {
      if (raw && selected === raw) {
        events.onEnd();
      }
    },
    onDrain() {
      if (raw && selected === raw) {
        events.onDrain();
      }
    },
    onClose(error) {
      if (destroyed) {
        return;
      }
      if (raw && selected === raw) {
        events.onClose(error);
      } else if (!selected) {
        scheduleBridge(error?.message || "closed");
      }
    },
  };

  if (opts.rawProbeMs > 0) {
    try {
      raw = base.connect(address, rawEvents);
      rawAssigned = true;
      if (earlyRawConnect) {
        handleRawConnect();
      }
      if (!selected && !bridging && !destroyed) {
        fallbackTimer = setTimeout(() => {
          scheduleBridge("probe timeout");
        }, opts.rawProbeMs);
      }
    } catch (error) {
      openBridge(error instanceof Error ? error.message : "connect failed");
    }
  } else {
    openBridge("configured");
  }

  return {
    write(data) {
      if (destroyed) {
        return;
      }
      if (selected) {
        selected.write(data);
      } else {
        pending.push(data.slice());
      }
    },
    end() {
      ended = true;
      selected?.end();
    },
    destroy() {
      if (destroyed) {
        return;
      }
      destroyed = true;
      if (fallbackTimer !== undefined) {
        clearTimeout(fallbackTimer);
        fallbackTimer = undefined;
      }
      raw?.destroy();
      if (selected && selected !== raw) {
        selected.destroy();
      }
      pending.length = 0;
    },
    pause() {
      selected?.pause();
    },
    resume() {
      selected?.resume();
    },
    get buffered() {
      return selected?.buffered ?? pending.reduce((n, c) => n + c.length, 0);
    },
  };
}

function deferredConnect(
  events: NetConnectionEvents,
  io: HostPump,
  open: (innerEvents: NetConnectionEvents) => NetConnection,
  onClosed: () => void,
): NetConnection {
  let inner: NetConnection | undefined;
  let destroyed = false;
  let connected = false;
  let earlyConnect = false;
  let ended = false;
  let paused = false;
  const pending: Array<Uint8Array> = [];

  const completeConnect = () => {
    if (destroyed || connected || !inner) {
      return;
    }
    connected = true;
    if (paused) {
      inner.pause();
    }
    for (const chunk of pending) {
      inner.write(chunk);
    }
    pending.length = 0;
    if (ended) {
      inner.end();
    }
    events.onConnect();
  };

  const wrappedEvents: NetConnectionEvents = {
    onConnect() {
      if (destroyed || connected) {
        return;
      }
      if (!inner) {
        earlyConnect = true;
        return;
      }
      completeConnect();
    },
    onData(data) {
      if (!destroyed) {
        events.onData(data);
      }
    },
    onEnd() {
      if (!destroyed) {
        events.onEnd();
      }
    },
    onDrain() {
      if (!destroyed) {
        events.onDrain();
      }
    },
    onClose(error) {
      if (destroyed) {
        return;
      }
      destroyed = true;
      inner = undefined;
      pending.length = 0;
      onClosed();
      events.onClose(error);
    },
  };

  const connection: NetConnection = {
    write(data) {
      if (destroyed) {
        return;
      }
      if (inner && connected) {
        inner.write(data);
      } else {
        pending.push(data.slice());
      }
    },
    end() {
      ended = true;
      if (inner && connected) {
        inner.end();
      }
    },
    destroy() {
      if (destroyed) {
        return;
      }
      destroyed = true;
      const current = inner;
      inner = undefined;
      pending.length = 0;
      onClosed();
      current?.destroy();
    },
    pause() {
      paused = true;
      if (inner && connected) {
        inner.pause();
      }
    },
    resume() {
      paused = false;
      if (inner && connected) {
        inner.resume();
      }
    },
    get buffered() {
      return (inner?.buffered ?? 0) + pending.reduce((n, c) => n + c.length, 0);
    },
  };

  // directBackend's connect()/lookup() are host I/O and must start inside a
  // live Worker request, not from the kernel's JSPI syscall path.
  io.add(async () => {
    if (destroyed) {
      return;
    }
    try {
      const created = open(wrappedEvents);
      if (destroyed) {
        created.destroy();
        return;
      }
      inner = created;
      if (earlyConnect) {
        completeConnect();
      }
    } catch (error) {
      if (!destroyed) {
        destroyed = true;
        pending.length = 0;
        onClosed();
        events.onClose(error instanceof Error ? error : new Error(String(error)));
      }
    }
  });
  return connection;
}

function connectRaw(base: NetBackend, address: { host: string; port: number }, events: NetConnectionEvents) {
  egressStats.rawConnections++;
  return base.connect(address, events);
}

/** Egress counters for /remote/diagnostics. */
export function guestEgressStats() {
  return { ...egressStats };
}

function createGuestBackend(opts: {
  base: NetBackend;
  io: HostPump;
  issuer: CertificateIssuer;
  log: (msg: string) => void;
  allowedPorts: ReadonlySet<number>;
  maxConnections: number;
  rawProbeMs: number;
  fetchTimeoutMs: number;
  maxRequestBodyBytes: number;
}): NetBackend {
  const base = opts.base;
  const active = new Set<NetConnection>();
  const basePing = base.ping?.bind(base);
  const baseClose = base.close?.bind(base);

  const backend: NetBackend = {
    async lookup(name: string): Promise<Array<string>> {
      const clean = cleanLookupName(name);
      if (!clean) {
        throw notFound(name);
      }
      const addresses = await runInPump(opts.io, () => base.lookup(clean));
      const publicAddresses = addresses.filter((address) => isPublicIPv4(address));
      if (!publicAddresses.length) {
        throw notFound(name);
      }
      return publicAddresses;
    },
    connect(address, events) {
      if (active.size >= opts.maxConnections || !opts.allowedPorts.has(address.port) || !isPublicIPv4(address.host)) {
        opts.log(`[egress] refused ${address.host}:${address.port} active=${active.size} port=${address.port}`);
        queueMicrotask(() => {
          events.onClose(new Error("Guest egress refused"));
        });
        return refused;
      }
      const holder: { connection?: NetConnection } = {};
      const connection = deferredConnect(
        events,
        opts.io,
        (innerEvents) => isCloudflareIp(address.host)
          ? connectCloudflare(base, address, innerEvents, {
              io: opts.io,
              issuer: opts.issuer,
              log: opts.log,
              rawProbeMs: opts.rawProbeMs,
              fetchTimeoutMs: opts.fetchTimeoutMs,
              maxRequestBodyBytes: opts.maxRequestBodyBytes,
            })
          : connectRaw(base, address, innerEvents),
        () => {
          if (holder.connection) {
            active.delete(holder.connection);
          }
        },
      );
      holder.connection = connection;
      active.add(connection);
      return connection;
    },
    close() {
      for (const connection of active) {
        try {
          connection.destroy();
        } catch {
          /* ignore close errors */
        }
      }
      active.clear();
      baseClose?.();
    },
  };
  if (basePing) {
    backend.ping = (host, timeoutMs) => runInPump(opts.io, () => basePing(host, timeoutMs));
  }
  return backend;
}

export class GuestNetwork extends NetStack {
  readonly io: HostPump;
  readonly caCertPem: string;
  readonly caCertPath: string;
  readonly issuer: CertificateIssuer;

  constructor(opts: {
    issuer: CertificateIssuer;
    io?: HostPump;
    log?: (msg: string) => void;
    allowedPorts?: ReadonlyArray<number>;
    maxConnections?: number;
    cloudflareRawProbeMs?: number;
    fetchTimeoutMs?: number;
    maxRequestBodyBytes?: number;
    caCertPath?: string;
    backend?: NetBackend;
  }) {
    const log = opts.log ?? (() => undefined);
    const io = opts.io ?? new HostPump(log);
    const allowedPorts = new Set(opts.allowedPorts ?? DEFAULT_ALLOWED_PORTS);
    const base = opts.backend ?? directBackend();
    const backend = createGuestBackend({
      base,
      io,
      issuer: opts.issuer,
      log,
      allowedPorts,
      maxConnections: opts.maxConnections ?? DEFAULT_MAX_CONNECTIONS,
      rawProbeMs: opts.cloudflareRawProbeMs ?? DEFAULT_CLOUDFLARE_RAW_PROBE_MS,
      fetchTimeoutMs: opts.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS,
      maxRequestBodyBytes: opts.maxRequestBodyBytes ?? DEFAULT_MAX_REQUEST_BODY_BYTES,
    });
    super({ backend, log: opts.log });
    this.io = io;
    this.issuer = opts.issuer;
    this.caCertPem = opts.issuer.caCertPem;
    this.caCertPath = opts.caCertPath ?? DEFAULT_GUEST_CA_CERT_PATH;
  }

  /** Resolve when at least one HostPump job is waiting (for request loops). */
  needed(): Promise<void> {
    return this.io.needed();
  }

  /** Run queued fetch/crypto jobs in the current live Worker request. */
  pump(): Promise<void> {
    return this.io.pump();
  }

  /**
   * Await a guest operation while pumping network jobs from this live request.
   * Use this around vm.exec(), vm.connect(), vm.fetch(), or long-lived stream
   * loops so bridged TLS/fetch work does not run outside a request context.
   */
  async pumpWhile<T>(operation: Promise<T>): Promise<T> {
    const state: { outcome?: { ok: true; value: T } | { ok: false; error: unknown } } = {};
    const pending = operation.then(
      (value) => {
        state.outcome = { ok: true, value };
      },
      (error: unknown) => {
        state.outcome = { ok: false, error };
      },
    );
    for (;;) {
      const outcome = state.outcome;
      if (outcome) {
        if (outcome.ok) {
          return outcome.value;
        }
        throw outcome.error;
      }
      const waiter = this.io.wait();
      try {
        await Promise.race([pending, waiter.promise]);
      } finally {
        waiter.cancel();
      }
      if (this.io.hasJobs()) {
        await this.io.pump();
      }
    }
  }

  /** Write the per-boot CA cert into the guest and its system trust bundle. */
  installCaCert(vm: Pick<KernelHandle, "exec">): Promise<void> {
    return installGuestCaCert(vm, this.caCertPem, this.caCertPath);
  }

  override backendHost(ip: number): string | null {
    const host = super.backendHost(ip);
    return host && isPublicIPv4(host) ? host : null;
  }

  override close() {
    super.close();
    try {
      this.backend.close?.();
    } catch {
      /* ignore close errors */
    }
  }
}

export async function createGuestNetwork(options: GuestNetworkOptions = {}): Promise<GuestNetwork> {
  let caKeyPem = options.caKeyPem;
  let caCertPem = options.caCertPem;
  if (!caKeyPem && !caCertPem) {
    const generated = await generateCaCertificate();
    caKeyPem = generated.keyPem;
    caCertPem = generated.certPem;
  } else if (!caKeyPem || !caCertPem) {
    throw new Error("createGuestNetwork: provide both caKeyPem and caCertPem, or neither to generate a CA");
  }
  const issuer = createCertificateIssuer(caKeyPem, caCertPem);
  return new GuestNetwork({
    issuer,
    log: options.log,
    allowedPorts: options.allowedPorts,
    maxConnections: options.maxConnections,
    cloudflareRawProbeMs: options.cloudflareRawProbeMs,
    fetchTimeoutMs: options.fetchTimeoutMs,
    maxRequestBodyBytes: options.maxRequestBodyBytes,
    caCertPath: options.caCertPath,
    backend: options.backend,
  });
}

/**
 * Install the guest network CA into Alpine's trust bundle. Idempotent.
 * Main integration should call this after boot and before starting agents.
 */
export async function installGuestCaCert(
  vm: Pick<KernelHandle, "exec">,
  caCertPem: string,
  caCertPath = DEFAULT_GUEST_CA_CERT_PATH,
): Promise<void> {
  const script = `
set -e
umask 022
mkdir -p /etc/ssl/certs
cert="$1"
cat > "$cert"
chmod 644 "$cert"
line=$(sed -n '2p' "$cert")
bundle=/etc/ssl/certs/ca-certificates.crt
touch "$bundle"
if ! grep -Fq "$line" "$bundle"; then
  printf '\\n' >> "$bundle"
  cat "$cert" >> "$bundle"
fi
chmod 644 "$bundle"
if [ -f /etc/ssl/cert.pem ] && [ ! -L /etc/ssl/cert.pem ]; then
  if ! grep -Fq "$line" /etc/ssl/cert.pem; then
    printf '\\n' >> /etc/ssl/cert.pem
    cat "$cert" >> /etc/ssl/cert.pem
  fi
fi
`;
  const result = await vm.exec("/bin/sh", ["-ec", script, "sh", caCertPath], {
    user: "root",
    input: caCertPem.trimEnd() + "\n",
    timeout: 12_000,
  });
  if (result.exitCode !== 0) {
    throw new Error(`Installing guest network CA failed (${result.exitCode}): ${result.stderr || result.stdout}`);
  }
}

export { parseIPv4 };
