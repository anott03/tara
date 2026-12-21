// Per-guest MITM CA and leaf certificates for Cloudflare destinations that
// Worker connect() cannot reach. ECDSA P-256 / SHA-256, matching TLS 1.3.

import { containsControlOrWhitespace, isIPv4, parseIPv4 } from "./ip.ts";

const te = new TextEncoder();
const CA_COMMON_NAME = "unkernel-rex guest network CA";

export function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const b64 = pem.replaceAll(/-----BEGIN [A-Z ]+-----/g, "").replaceAll(/-----END [A-Z ]+-----/g, "").replaceAll(/\s+/g, "");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {out[i] = bin.charCodeAt(i);}
  return out;
}

export function derToPem(der: Uint8Array, label: string): string {
  let bin = "";
  for (let i = 0; i < der.length; i++) {bin += String.fromCharCode(der[i]);}
  const b64 = btoa(bin);
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function derLen(n: number) {
  if (n < 0x80) {return Uint8Array.of(n);}
  if (n < 0x1_00) {return Uint8Array.of(0x81, n);}
  if (n < 0x1_00_00) {return Uint8Array.of(0x82, n >> 8, n & 0xff);}
  throw new Error("DER length too large");
}

function enc(tag: number, ...parts: Array<Uint8Array>) {
  let len = 0;
  for (const p of parts) {len += p.length;}
  const l = derLen(len);
  const out = new Uint8Array(1 + l.length + len);
  out[0] = tag;
  out.set(l, 1);
  let o = 1 + l.length;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const seq = (...p: Array<Uint8Array>) => enc(0x30, ...p);
const set = (...p: Array<Uint8Array>) => enc(0x31, ...p);
const ctx = (n: number, ...p: Array<Uint8Array>) => enc(0xa0 | n, ...p);
const oid = (d: Array<number>) => enc(0x06, Uint8Array.from(d));
const u8 = (t: number, s: string | Uint8Array) => enc(t, typeof s === "string" ? te.encode(s) : s);

function integer(bytes: Uint8Array) {
  let v = bytes;
  while (v.length > 1 && v[0] === 0) {v = v.subarray(1);}
  if (v[0] & 0x80) {
    const padded = new Uint8Array(v.length + 1);
    padded.set(v, 1);
    v = padded;
  }
  return enc(0x02, v);
}

function bitString(bytes: Uint8Array, unused = 0) {
  const body = new Uint8Array(1 + bytes.length);
  body[0] = unused;
  body.set(bytes, 1);
  return enc(0x03, body);
}

export function p1363ToDer(sig: Uint8Array) {
  const mid = sig.length / 2;
  return seq(integer(sig.subarray(0, mid)), integer(sig.subarray(mid)));
}

// Walk a DER SEQUENCE and return the Nth child (0-based) as a view into `der`,
// including its tag and length bytes.
function derChild(der: Uint8Array, index: number, start = 0) {
  if (der[start] !== 0x30 && (der[start] & 0xc0) !== 0xa0) {throw new Error("expected sequence");}
  let i = start + 1;
  let len = der[i++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let k = 0; k < n; k++) {len = (len << 8) | der[i++];}
  }
  const end = i + len;
  let seen = 0;
  while (i < end) {
    const tagAt = i;
    i++;
    let l = der[i++];
    if (l & 0x80) {
      const n = l & 0x7f;
      l = 0;
      for (let k = 0; k < n; k++) {l = (l << 8) | der[i++];}
    }
    const next = i + l;
    if (seen === index) {return der.subarray(tagAt, next);}
    i = next;
    seen++;
  }
  throw new Error("DER child not found");
}

const OID_EC_PUB = oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
const OID_P256 = oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
const OID_ECDSA_SHA256 = oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
const ALG_ECDSA_SHA256 = seq(OID_ECDSA_SHA256);
const OID_BC = oid([0x55, 0x1d, 0x13]);
const OID_KU = oid([0x55, 0x1d, 0x0f]);
const OID_SAN = oid([0x55, 0x1d, 0x11]);
const OID_EKU = oid([0x55, 0x1d, 0x25]);
const OID_SERVER_AUTH = oid([0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);

function extension(id: Uint8Array, critical: boolean, value: Uint8Array) {
  return seq(id, ...(critical ? [u8(0x01, Uint8Array.of(0xff))] : []), enc(0x04, value));
}

function utc(date: Date) {
  const yy = String(date.getUTCFullYear() % 100).padStart(2, "0");
  const mo = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return u8(0x17, `${yy}${mo}${dd}${hh}${mm}${ss}Z`);
}

function cn(name: string) {
  return seq(set(seq(oid([0x55, 0x04, 0x03]), u8(0x0c, name))));
}

function randomSerial() {
  const serial = new Uint8Array(16);
  crypto.getRandomValues(serial);
  serial[0] &= 0x7f;
  if (serial[0] === 0) {serial[0] = 1;}
  return serial;
}

function spkiFromRaw(raw: Uint8Array) {
  return seq(seq(OID_EC_PUB, OID_P256), bitString(raw));
}

function tbsSubject(tbs: Uint8Array) {
  const first = derChild(tbs, 0);
  const offset = first[0] === 0xa0 ? 1 : 0;
  return derChild(tbs, offset + 4);
}

export interface GeneratedCa {
  keyPem: string;
  certPem: string;
  certDer: Uint8Array;
}

/** Generate a fresh ECDSA P-256 CA for one guest boot. */
export async function generateCaCertificate(): Promise<GeneratedCa> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const now = new Date();
  const start = new Date(now.getTime() - 24 * 3600 * 1000);
  const end = new Date(now.getTime() + 3650 * 24 * 3600 * 1000);
  const name = cn(CA_COMMON_NAME);
  const tbs = seq(
    ctx(0, integer(Uint8Array.of(2))), // v3
    integer(randomSerial()),
    ALG_ECDSA_SHA256,
    name, // issuer
    seq(utc(start), utc(end)),
    name, // subject
    spkiFromRaw(raw),
    ctx(3, seq(
      // BasicConstraints: critical, cA=true
      extension(OID_BC, true, seq(u8(0x01, Uint8Array.of(0xff)))),
      // KeyUsage: critical, keyCertSign + cRLSign
      extension(OID_KU, true, bitString(Uint8Array.of(0x06), 1)),
    )),
  );
  const sig = p1363ToDer(new Uint8Array(await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    pair.privateKey,
    tbs,
  )));
  const certDer = seq(tbs, ALG_ECDSA_SHA256, bitString(sig));
  const keyDer = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  return {
    keyPem: derToPem(keyDer, "PRIVATE KEY"),
    certPem: derToPem(certDer, "CERTIFICATE"),
    certDer,
  };
}

export type HostCertificate = {
  hostname: string;
  certsDer: Array<Uint8Array>;
  key: CryptoKey;
};

export interface CertificateIssuer {
  readonly caCertPem: string;
  readonly caCertDer: Uint8Array;
  issueHostCertificate(hostname: string): Promise<HostCertificate>;
}

/** Issue short-lived leaf certificates signed by the supplied CA. */
export function createCertificateIssuer(caKeyPem: string, caCertPem: string): CertificateIssuer {
  const keyTrimmed = caKeyPem.trim();
  if (!keyTrimmed.includes("BEGIN")) {throw new Error("Guest network CA private key is missing");}
  const caDer = pemToDer(caCertPem);
  const caTbs = derChild(caDer, 0);
  const issuerName = tbsSubject(caTbs);
  const cache = new Map<string, Promise<HostCertificate>>();
  let caKeyPromise: Promise<CryptoKey> | undefined;

  function caKey() {
    return caKeyPromise ??= crypto.subtle.importKey(
      "pkcs8",
      pemToDer(keyTrimmed),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
  }

  async function mint(hostname: string): Promise<HostCertificate> {
    const clean = hostname.trim().toLowerCase().replace(/\.$/, "");
    if (!clean || clean.length > 253 || containsControlOrWhitespace(clean) || clean.includes("/") || clean.includes(":")) {
      throw new Error("Invalid certificate hostname");
    }
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    const now = new Date();
    const start = new Date(now.getTime() - 24 * 3600 * 1000);
    const end = new Date(now.getTime() + 800 * 24 * 3600 * 1000);
    const ip = parseIPv4(clean);
    const san = ip
      ? enc(0x30, enc(0x87, Uint8Array.of(...ip)))
      : enc(0x30, enc(0x82, te.encode(clean)));
    const extensions = ctx(3, seq(
      extension(OID_BC, true, seq()), // CA:false
      // KeyUsage: critical, digitalSignature + keyEncipherment
      extension(OID_KU, true, bitString(Uint8Array.of(0xa0), 5)),
      extension(OID_EKU, false, seq(OID_SERVER_AUTH)),
      extension(OID_SAN, false, san),
    ));
    const tbs = seq(
      ctx(0, integer(Uint8Array.of(2))),
      integer(randomSerial()),
      ALG_ECDSA_SHA256,
      issuerName,
      seq(utc(start), utc(end)),
      cn(clean),
      spkiFromRaw(raw),
      extensions,
    );
    const sig = p1363ToDer(new Uint8Array(await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      await caKey(),
      tbs,
    )));
    const cert = seq(tbs, ALG_ECDSA_SHA256, bitString(sig));
    return { hostname: clean, certsDer: [cert, caDer], key: pair.privateKey };
  }

  return {
    caCertPem,
    caCertDer: caDer,
    issueHostCertificate(hostname: string) {
      const key = hostname.trim().toLowerCase().replace(/\.$/, "");
      const existing = cache.get(key);
      if (existing) {return existing;}
      const issued = mint(key);
      cache.set(key, issued);
      issued.catch(() => { if (cache.get(key) === issued) {cache.delete(key);} });
      return issued;
    },
  };
}

export { isIPv4 };
