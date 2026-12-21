// Pure-JS IPv4 helpers so the guest network does not depend on node:net
// BlockList behavior in workerd.

export type IPv4 = [number, number, number, number];

/** Reject ASCII control characters, whitespace, and DEL. */
export function containsControlOrWhitespace(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/** Strict dotted-quad parser: rejects leading zeros and out-of-range octets. */
export function parseIPv4(host: string): IPv4 | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) {
    return null;
  }
  if (m.slice(1).some((part) => part.length > 1 && part.startsWith("0"))) {
    return null;
  }
  const octets = m.slice(1).map(Number);
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  const [a, b, c, d] = octets;
  if (a === undefined || b === undefined || c === undefined || d === undefined) {
    return null;
  }
  return [a, b, c, d];
}

export function isIPv4(host: string): boolean {
  return parseIPv4(host) !== null;
}

function ipToNumber(ip: IPv4): number {
  return (((ip[0] << 24) | (ip[1] << 16) | (ip[2] << 8) | ip[3]) >>> 0);
}

/** True only for globally routable unicast IPv4 addresses. */
export function isPublicIPv4(host: string): boolean {
  const ip = parseIPv4(host);
  if (!ip) {
    return false;
  }
  const [a, b, c] = ip;
  if (a === 0) {
    return false; // 0.0.0.0/8 "this network"
  }
  if (a === 10) {
    return false; // 10.0.0.0/8 private
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return false; // 100.64.0.0/10 CGNAT
  }
  if (a === 127) {
    return false; // 127.0.0.0/8 loopback
  }
  if (a === 169 && b === 254) {
    return false; // 169.254.0.0/16 link-local / metadata
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return false; // 172.16.0.0/12 private
  }
  if (a === 192 && b === 0 && c === 0) {
    return false; // 192.0.0.0/24 IETF protocol assignments
  }
  if (a === 192 && b === 0 && c === 2) {
    return false; // 192.0.2.0/24 TEST-NET-1
  }
  if (a === 192 && b === 88 && c === 99) {
    return false; // 192.88.99.0/24 6to4 relay anycast
  }
  if (a === 192 && b === 168) {
    return false; // 192.168.0.0/16 private
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return false; // 198.18.0.0/15 benchmark
  }
  if (a === 198 && b === 51 && c === 100) {
    return false; // 198.51.100.0/24 TEST-NET-2
  }
  if (a === 203 && b === 0 && c === 113) {
    return false; // 203.0.113.0/24 TEST-NET-3
  }
  if (a >= 224) {
    return false; // multicast, reserved, broadcast
  }
  return true;
}

// https://www.cloudflare.com/ips-v4/ — Workers connect() cannot open sockets
// to these ranges, so HTTP/HTTPS to them must go through fetch().
const CLOUDFLARE_V4: ReadonlyArray<readonly [string, number]> = [
  ["173.245.48.0", 20],
  ["103.21.244.0", 22],
  ["103.22.200.0", 22],
  ["103.31.4.0", 22],
  ["141.101.64.0", 18],
  ["108.162.192.0", 18],
  ["190.93.240.0", 20],
  ["188.114.96.0", 20],
  ["197.234.240.0", 22],
  ["198.41.128.0", 17],
  ["162.158.0.0", 15],
  ["104.16.0.0", 13],
  ["104.24.0.0", 14],
  ["172.64.0.0", 13],
  ["131.0.72.0", 22],
];

const CLOUDFLARE_NETS = CLOUDFLARE_V4.map(([address, prefix]) => {
  const ip = parseIPv4(address);
  if (!ip) {
    throw new Error(`Invalid Cloudflare range ${address}/${prefix}`);
  }
  const mask = prefix === 0 ? 0 : (0xff_ff_ff_ff << (32 - prefix)) >>> 0;
  return { net: (ipToNumber(ip) & mask) >>> 0, mask };
});

export function isCloudflareIp(host: string): boolean {
  const ip = parseIPv4(host);
  if (!ip) {
    return false;
  }
  const n = ipToNumber(ip);
  return CLOUDFLARE_NETS.some(({ net, mask }) => ((n & mask) >>> 0) === net);
}

/** Reject hostnames that should never be handed to Worker fetch() (SSRF guard). */
export function isSafeFetchHost(raw: string): boolean {
  const host = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!host || host.length > 253) {
    return false;
  }
  if (parseIPv4(host)) {
    return isPublicIPv4(host);
  }
  if (host.startsWith("[") || host.includes(":") || host.includes("/") || host.includes("@")) {
    return false;
  }
  if (containsControlOrWhitespace(host)) {
    return false;
  }
  if (!host.includes(".")) {
    return false;
  }
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
      host.endsWith(".internal") || host.endsWith(".home.arpa")) {
    return false;
  }
  return true;
}

export function normalizeFetchHost(raw: string): string | null {
  const host = raw.trim().toLowerCase().replace(/\.$/, "");
  return isSafeFetchHost(host) ? host : null;
}
