// Minimal TLS 1.3 server used only for Cloudflare destinations bridged through
// Worker fetch(). The guest verifies a per-boot CA installed by the host.

import type { NetConnectionEvents } from "unkernel/web";
import { p1363ToDer } from './ca.ts';
import type { CertificateIssuer, HostCertificate } from './ca.ts';
import type { HostPump } from "./host-pump.ts";

const te = new TextEncoder();
const TLS13 = 0x03_04;
const AES_128_GCM_SHA256 = 0x13_01;
const GROUP_X25519 = 0x00_1d;
const SIG_ECDSA_P256_SHA256 = 0x04_03;
const EMPTY_SHA256 = hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

function hex(s: string) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);}
  return out;
}

function copyBytes(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(data.length);
  out.set(data);
  return out;
}

function u16(n: number) { return Uint8Array.of((n >> 8) & 0xff, n & 0xff); }
function u24(n: number) { return Uint8Array.of((n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff); }
function concat(...parts: Array<Uint8Array>) {
  let n = 0;
  for (const p of parts) {n += p.length;}
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function vec(lenBytes: number, data: Uint8Array) {
  const n = data.length;
  const prefix = new Uint8Array(lenBytes);
  for (let i = 0; i < lenBytes; i++) {prefix[lenBytes - 1 - i] = (n >> (8 * i)) & 0xff;}
  return concat(prefix, data);
}

async function sha256(data: Uint8Array) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", copyBytes(data)));
}

async function hmac(keyBytes: Uint8Array, data: Uint8Array) {
  const key = await crypto.subtle.importKey("raw", copyBytes(keyBytes), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, copyBytes(data)));
}

async function hkdfExtract(salt: Uint8Array, ikm: Uint8Array) {
  return hmac(salt.length ? salt : new Uint8Array(32), ikm);
}

async function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number) {
  const out = new Uint8Array(length);
  let prev = new Uint8Array(0);
  let t = 1;
  let o = 0;
  while (o < length) {
    prev = await hmac(prk, concat(prev, info, Uint8Array.of(t)));
    out.set(prev.subarray(0, Math.min(prev.length, length - o)), o);
    o += prev.length;
    t++;
  }
  return out;
}

async function expandLabel(secret: Uint8Array, label: string, context: Uint8Array, length: number) {
  const full = te.encode("tls13 " + label);
  const info = concat(u16(length), vec(1, full), vec(1, context));
  return hkdfExpand(secret, info, length);
}

function xorNonce(iv: Uint8Array, seq: number) {
  const nonce = new Uint8Array(iv);
  let n = BigInt(seq) & 0xff_ff_ff_ff_ff_ff_ff_ffn;
  for (let i = 0; i < 8; i++) {
    nonce[nonce.length - 1 - i] ^= Number(n & 0xffn);
    n >>= 8n;
  }
  return nonce;
}

class TrafficKeys {
  seq = 0;
  key: CryptoKey;
  iv: Uint8Array;
  constructor(key: CryptoKey, iv: Uint8Array) {
    this.key = key;
    this.iv = iv;
  }
  async encrypt(contentType: number, plaintext: Uint8Array) {
    const inner = concat(plaintext, Uint8Array.of(contentType));
    const len = inner.length + 16;
    const header = Uint8Array.of(0x17, 0x03, 0x03, (len >> 8) & 0xff, len & 0xff);
    const iv = xorNonce(this.iv, this.seq++);
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: copyBytes(header), tagLength: 128 },
      this.key,
      copyBytes(inner),
    ));
    return concat(header, ct);
  }
  async decrypt(header: Uint8Array, ciphertext: Uint8Array) {
    const iv = xorNonce(this.iv, this.seq++);
    const inner = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: copyBytes(header), tagLength: 128 },
      this.key,
      copyBytes(ciphertext),
    ));
    if (!inner.length) {throw new Error("empty TLS record");}
    let end = inner.length - 1;
    while (end >= 0 && inner[end] === 0) {end--;}
    if (end < 0) {throw new Error("padding-only TLS record");}
    return { type: inner[end], plaintext: inner.subarray(0, end) };
  }
}

async function trafficFromSecret(secret: Uint8Array) {
  const rawKey = await expandLabel(secret, "key", new Uint8Array(0), 16);
  const iv = await expandLabel(secret, "iv", new Uint8Array(0), 12);
  const key = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  return new TrafficKeys(key, iv);
}

function handshake(type: number, body: Uint8Array) {
  return concat(Uint8Array.of(type), u24(body.length), body);
}

function ext(type: number, body: Uint8Array) {
  return concat(u16(type), u16(body.length), body);
}

function record(type: number, body: Uint8Array, version = 0x03_03) {
  return concat(Uint8Array.of(type, version >> 8, version & 0xff), u16(body.length), body);
}

type ClientHello = {
  sessionId: Uint8Array;
  sni: string;
  alpn: Array<string>;
  x25519?: Uint8Array;
  supportsTls13: boolean;
  supportsEcdsaP256: boolean;
};

function readU16(buf: Uint8Array, i: number) { return (buf[i] << 8) | buf[i + 1]; }

function parseClientHello(message: Uint8Array): ClientHello {
  if (message[0] !== 1) {throw new Error("not a ClientHello");}
  const len = (message[1] << 16) | (message[2] << 8) | message[3];
  const body = message.subarray(4, 4 + len);
  if (body.length !== len) {throw new Error("truncated ClientHello");}
  let i = 2; // legacy_version
  i += 32; // random
  const sidLen = body[i++];
  const sessionId = body.subarray(i, i + sidLen);
  i += sidLen;
  const csLen = readU16(body, i); i += 2;
  i += csLen;
  const compLen = body[i++];
  i += compLen;
  if (i + 2 > body.length) {throw new Error("ClientHello has no extensions");}
  const extLen = readU16(body, i); i += 2;
  const extEnd = i + extLen;
  let sni = "";
  const alpn: Array<string> = [];
  let x25519: Uint8Array | undefined;
  let supportsTls13 = false;
  let supportsEcdsaP256 = false;
  while (i + 4 <= extEnd) {
    const typ = readU16(body, i);
    const l = readU16(body, i + 2);
    const v = body.subarray(i + 4, i + 4 + l);
    i += 4 + l;
    if (typ === 0) { // server_name
      let j = 2;
      while (j + 3 <= v.length) {
        const ntype = v[j];
        const nl = readU16(v, j + 1);
        if (ntype === 0) {sni = new TextDecoder().decode(v.subarray(j + 3, j + 3 + nl));}
        j += 3 + nl;
      }
    } else if (typ === 16) { // ALPN
      let j = 2;
      while (j < v.length) {
        const n = v[j++];
        alpn.push(new TextDecoder().decode(v.subarray(j, j + n)));
        j += n;
      }
    } else if (typ === 43) { // supported_versions
      const n = v[0];
      for (let j = 1; j + 1 < 1 + n; j += 2) {if (readU16(v, j) === TLS13) {supportsTls13 = true;}}
    } else if (typ === 13) { // signature_algorithms
      for (let j = 2; j + 1 < v.length; j += 2) {if (readU16(v, j) === SIG_ECDSA_P256_SHA256) {supportsEcdsaP256 = true;}}
    } else if (typ === 51) { // key_share
      let j = 2;
      while (j + 4 <= v.length) {
        const group = readU16(v, j);
        const kl = readU16(v, j + 2);
        const key = v.subarray(j + 4, j + 4 + kl);
        j += 4 + kl;
        if (group === GROUP_X25519 && key.length === 32) {x25519 = key;}
      }
    }
  }
  return { sessionId, sni, alpn, x25519, supportsTls13, supportsEcdsaP256 };
}

const VERIFY_CONTEXT = te.encode("TLS 1.3, server CertificateVerify");
const VERIFY_PAD = new Uint8Array(64).fill(0x20);

export type TlsServer = {
  write(data: Uint8Array): void;
  send(data: Uint8Array): Promise<void>;
  end(): void;
  destroy(): void;
};

export function startTls13Server(opts: {
  events: NetConnectionEvents;
  onCleartext(data: Uint8Array): void;
  onHello?(sni: string): void;
  onOpen(): void;
  onClose(error: Error | null): void;
  io: HostPump;
  issuer: CertificateIssuer;
  fallbackHost?: string;
}): TlsServer {
  const ev = opts.events;
  let buffer = new Uint8Array(0);
  let clientHelloBuffer = new Uint8Array(0);
  let closed = false;
  let started = false;
  let pending = Promise.resolve();
  let serverHs: TrafficKeys | undefined;
  let clientHs: TrafficKeys | undefined;
  let serverApp: TrafficKeys | undefined;
  let clientApp: TrafficKeys | undefined;
  const pendingApp: Array<Uint8Array> = [];

  const fail = (error: Error) => {
    if (closed) {return;}
    closed = true;
    opts.onClose(error);
  };

  const emit = (data: Uint8Array) => {
    if (!closed && data.length) {ev.onData(data);}
  };

  // Crypto must run in a live Worker request (HostPump), not as a microtask
  // from the guest TCP write JSPI syscall.
  const queue = (job: () => Promise<void>) => {
    pending = pending.then(() => new Promise<void>((resolve, reject) => {
      opts.io.add(() => job().then(resolve, reject));
    })).catch((error: unknown) => fail(error instanceof Error ? error : new Error(String(error))));
  };

  let clientFinishedKey: Uint8Array | undefined;
  let clientTranscript: Uint8Array | undefined;
  let sawClientFinished = false;

  async function handshakeFromClientHello(first: Uint8Array) {
    const ch = parseClientHello(first);
    if (!ch.supportsTls13) {throw new Error("client does not offer TLS 1.3");}
    if (!ch.supportsEcdsaP256) {throw new Error("client does not offer ecdsa_secp256r1_sha256");}
    if (!ch.x25519) {throw new Error("client did not offer an X25519 key share");}
    const certName = ch.sni || opts.fallbackHost || "localhost";
    opts.onHello?.(ch.sni);
    const cert: HostCertificate = await opts.issuer.issueHostCertificate(certName);

    const serverKp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const serverPub = new Uint8Array(await crypto.subtle.exportKey("raw", serverKp.publicKey));
    const peer = await crypto.subtle.importKey("raw", copyBytes(ch.x25519), { name: "X25519" }, false, []);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: peer }, serverKp.privateKey, 256));

    const serverRandom = new Uint8Array(32);
    crypto.getRandomValues(serverRandom);
    const keyShare = concat(u16(GROUP_X25519), vec(2, serverPub));
    const shBody = concat(
      u16(0x03_03),
      serverRandom,
      vec(1, ch.sessionId),
      u16(AES_128_GCM_SHA256),
      Uint8Array.of(0),
      vec(2, concat(
        ext(0x00_2b, u16(TLS13)),
        ext(0x00_33, keyShare),
      )),
    );
    const serverHello = handshake(2, shBody);
    emit(record(0x16, serverHello));
    if (ch.sessionId.length) {emit(record(0x14, Uint8Array.of(1)));} // middlebox CCS

    const helloHash = await sha256(concat(first, serverHello));
    const early = await hkdfExtract(new Uint8Array(32), new Uint8Array(32));
    const derived = await expandLabel(early, "derived", EMPTY_SHA256, 32);
    const handshakeSecret = await hkdfExtract(derived, shared);
    const clientHsSecret = await expandLabel(handshakeSecret, "c hs traffic", helloHash, 32);
    const serverHsSecret = await expandLabel(handshakeSecret, "s hs traffic", helloHash, 32);
    clientHs = await trafficFromSecret(clientHsSecret);
    serverHs = await trafficFromSecret(serverHsSecret);
    const serverFinishedKey = await expandLabel(serverHsSecret, "finished", new Uint8Array(0), 32);

    const alpnBody = ch.alpn.includes("http/1.1")
      ? ext(0x00_10, vec(2, concat(vec(1, te.encode("http/1.1")))))
      : new Uint8Array(0);
    const encExt = handshake(8, vec(2, alpnBody));
    const certEntries = concat(...cert.certsDer.map((der) => concat(vec(3, der), vec(2, new Uint8Array(0)))));
    const certificate = handshake(11, concat(vec(1, new Uint8Array(0)), vec(3, certEntries)));

    let transcript = concat(first, serverHello, encExt, certificate);
    const toSign = concat(VERIFY_PAD, VERIFY_CONTEXT, Uint8Array.of(0), await sha256(transcript));
    const rawSig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, cert.key, copyBytes(toSign)));
    const certificateVerify = handshake(15, concat(u16(SIG_ECDSA_P256_SHA256), vec(2, p1363ToDer(rawSig))));
    transcript = concat(transcript, certificateVerify);
    const finished = handshake(20, await hmac(serverFinishedKey, await sha256(transcript)));
    transcript = concat(transcript, finished);

    emit(await serverHs.encrypt(0x16, concat(encExt, certificate, certificateVerify, finished)));

    const derived2 = await expandLabel(handshakeSecret, "derived", EMPTY_SHA256, 32);
    const master = await hkdfExtract(derived2, new Uint8Array(32));
    const appHash = await sha256(transcript);
    serverApp = await trafficFromSecret(await expandLabel(master, "s ap traffic", appHash, 32));
    clientApp = await trafficFromSecret(await expandLabel(master, "c ap traffic", appHash, 32));
    clientFinishedKey = await expandLabel(clientHsSecret, "finished", new Uint8Array(0), 32);
    clientTranscript = transcript;
    started = true;
  }

  async function handleHandshakePlain(data: Uint8Array) {
    let i = 0;
    while (i + 4 <= data.length) {
      const len = (data[i + 1] << 16) | (data[i + 2] << 8) | data[i + 3];
      const msg = data.subarray(i, i + 4 + len);
      if (msg.length < 4 + len) {throw new Error("truncated client handshake");}
      i += 4 + len;
      if (msg[0] === 20) {
        if (!clientFinishedKey || !clientTranscript) {throw new Error("Finished before keys");}
        const expected = await hmac(clientFinishedKey, await sha256(clientTranscript));
        if (expected.length !== msg.length - 4 || !expected.every((b, k) => b === msg[k + 4])) {
          throw new Error("client Finished verify failed");
        }
        if (sawClientFinished) {continue;}
        sawClientFinished = true;
        opts.onOpen();
        for (const p of pendingApp) {opts.onCleartext(p);}
        pendingApp.length = 0;
      }
    }
  }

  async function ingest() {
    while (!closed && buffer.length >= 5) {
      const type = buffer[0];
      const length = readU16(buffer, 3);
      if (buffer.length < 5 + length) {return;}
      const header = buffer.subarray(0, 5);
      const body = buffer.subarray(5, 5 + length);
      buffer = buffer.subarray(5 + length);
      if (!started) {
        if (type !== 0x16) {throw new Error("expected handshake record");}
        clientHelloBuffer = concat(clientHelloBuffer, body);
        if (clientHelloBuffer.length < 4) {continue;}
        const need = 4 + ((clientHelloBuffer[1] << 16) | (clientHelloBuffer[2] << 8) | clientHelloBuffer[3]);
        if (clientHelloBuffer.length < need) {continue;}
        const first = clientHelloBuffer.subarray(0, need);
        clientHelloBuffer = new Uint8Array(0);
        await handshakeFromClientHello(first);
        continue;
      }
      if (type === 0x14) {continue;} // ChangeCipherSpec
      if (type === 0x15) {throw new Error("TLS alert from client");}
      if (type !== 0x17 && type !== 0x16) {throw new Error(`unexpected TLS record ${type}`);}
      const keys = sawClientFinished ? clientApp : clientHs;
      if (!keys) {throw new Error("no decrypt keys");}
      const inner = await keys.decrypt(header, body);
      if (inner.type === 0x16) {await handleHandshakePlain(inner.plaintext);}
      else if (inner.type === 0x15) {throw new Error("TLS alert from client");}
      else if (inner.type === 0x17) {
        if (sawClientFinished) {opts.onCleartext(inner.plaintext);}
        else {pendingApp.push(inner.plaintext);}
      }
    }
  }

  return {
    write(data: Uint8Array) {
      if (closed) {return;}
      const next = new Uint8Array(buffer.length + data.length);
      next.set(buffer);
      next.set(data, buffer.length);
      buffer = next;
      queue(ingest);
    },
    async send(data: Uint8Array) {
      if (closed || !data.length) {return;}
      if (!serverApp) {throw new Error("send before handshake");}
      // Already running in a HostPump job (HTTP bridge). Encrypt here so
      // records stay ordered; do not re-queue onto the same pump.
      emit(await serverApp.encrypt(0x17, data));
    },
    end() {
      if (closed) {return;}
      closed = true;
      opts.onClose(null);
    },
    destroy() {
      if (closed) {return;}
      closed = true;
      opts.onClose(null);
    },
  };
}
