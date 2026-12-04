// retyc-paste crypto format v1 (docs/SPEC.md §2), WebCrypto only.
const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });

export const PBKDF2_ITERATIONS = 600_000;
export const MAX_PLAINTEXT = 16 * 1024 * 1024; // default decompression bomb guard (see plaintextLimit)
const HKDF_INFO = "retyc-paste/v1/enc";

export type Bytes = Uint8Array<ArrayBuffer>;

export class DecryptError extends Error {
  constructor() {
    super("decryption failed");
  }
}

export interface Flags {
  burn: boolean;
  password: boolean;
}

export interface Sealed {
  ciphertext: Bytes;
  iv: Bytes;
  salt: Bytes;
  flags: Flags;
}

export function b64uEncode(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(s: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("invalid base64url");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(n: number): Bytes {
  return crypto.getRandomValues(new Uint8Array(n));
}

export const aad = (f: Flags): Bytes => te.encode(`retyc-paste:v1:${f.burn ? 1 : 0}:${f.password ? 1 : 0}`);

async function deriveKey(key: Bytes, salt: Bytes, password: string, hasPassword: boolean): Promise<CryptoKey> {
  if (key.length !== 32) throw new Error("invalid key");
  let ikm: Bytes = key;
  if (hasPassword) {
    if (!password) throw new Error("password required");
    const base = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
    const p = new Uint8Array(
      await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, base, 256),
    );
    ikm = new Uint8Array(64);
    ikm.set(key);
    ikm.set(p, 32);
  }
  const hk = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: te.encode(HKDF_INFO) },
    hk,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function pipe(data: Bytes, stream: CompressionStream | DecompressionStream, limit = Infinity): Promise<Bytes> {
  const writer = stream.writable.getWriter();
  writer.write(data).catch(() => {});
  writer.close().catch(() => {});
  const reader = stream.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      await reader.cancel();
      throw new Error("plaintext too large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

export const newKey = (): Bytes => randomBytes(32);

/** Compress + encrypt. Empty password = none. salt/iv overridable for tests only. */
export async function encrypt(
  key: Bytes,
  text: string,
  opts: { password?: string; burn?: boolean; salt?: Bytes; iv?: Bytes } = {},
): Promise<Sealed> {
  const flags: Flags = { burn: !!opts.burn, password: !!opts.password };
  const salt = opts.salt ?? randomBytes(16);
  const iv = opts.iv ?? randomBytes(12);
  const ek = await deriveKey(key, salt, opts.password ?? "", flags.password);
  const packed = await pipe(te.encode(text), new CompressionStream("deflate-raw"));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(flags) }, ek, packed));
  return { ciphertext: ct, iv, salt, flags };
}

/** Authenticate, decrypt and decompress. Throws DecryptError on wrong key/password/tampering. */
export async function decrypt(key: Bytes, s: Sealed, password = "", limit = MAX_PLAINTEXT): Promise<string> {
  const ek = await deriveKey(key, s.salt, password, s.flags.password);
  let packed: Bytes;
  try {
    packed = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: s.iv, additionalData: aad(s.flags) }, ek, s.ciphertext),
    );
  } catch {
    throw new DecryptError();
  }
  return td.decode(await pipe(packed, new DecompressionStream("deflate-raw"), limit));
}
