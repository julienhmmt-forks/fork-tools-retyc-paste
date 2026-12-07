// retyc-paste crypto formats v1 and v2 (docs/SPEC.md §2), WebCrypto only.
const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const PBKDF2_ITERATIONS = 600_000;
export const MAX_PLAINTEXT = 16 * 1024 * 1024; // default decompression bomb guard (see plaintextLimit)
const HKDF_INFO = "retyc-paste/v1/enc";

export type Bytes = Uint8Array<ArrayBuffer>;

export class DecryptError extends Error {
  constructor() {
    super("decryption failed");
  }
}

export class CorruptError extends Error {
  constructor() {
    super("This paste is corrupt.");
  }
}

export interface Flags {
  burn: boolean;
  password: boolean;
  /** Format version, 1 (text only) or 2 (title/language header); bound by the AAD. Default 1. */
  version?: number;
}

/** A decrypted paste: the text and its optional metadata (format v2). */
export interface Content {
  text: string;
  title?: string;
  language?: string;
}

export const MAX_TITLE_BYTES = 256;
const MAX_HEADER_BYTES = 4096;
const LANGUAGE_RE = /^[a-z0-9][a-z0-9+#._-]{0,31}$/;
// eslint-disable-next-line no-control-regex
/** Control and bidirectional formatting characters, refused in titles (SPEC §2). */
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

export const MSG_BAD_TITLE = `The title must be one line of at most ${MAX_TITLE_BYTES} bytes (UTF-8), without control characters.`;
export const validTitle = (t: string): boolean => t !== "" && te.encode(t).length <= MAX_TITLE_BYTES && !CONTROL_RE.test(t);
export const validLanguage = (l: string): boolean => LANGUAGE_RE.test(l);
export const supportedVersion = (v: number): boolean => v === 1 || v === 2;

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

export const aad = (f: Flags): Bytes => te.encode(`retyc-paste:v${f.version ?? 1}:${f.burn ? 1 : 0}:${f.password ? 1 : 0}`);

/** Encodes the plaintext: the text alone (v1), or a JSON header line then the text (v2). */
function encodeContent(c: Content): { version: number; plain: Bytes } {
  const title = c.title ?? "";
  const language = c.language ?? "";
  if (title && !validTitle(title)) throw new Error(MSG_BAD_TITLE);
  if (language && !validLanguage(language)) throw new Error("Invalid language.");
  if (!title && !language) return { version: 1, plain: te.encode(c.text) };
  const header: Record<string, string> = {};
  if (title) header.title = title;
  if (language) header.language = language;
  return { version: 2, plain: te.encode(JSON.stringify(header) + "\n" + c.text) };
}

/** Decodes a decompressed plaintext; invalid metadata values are dropped (SPEC §2). */
function decodeContent(version: number, plain: Bytes): Content {
  if (version === 1) return { text: td.decode(plain) };
  const i = plain.indexOf(0x0a);
  if (i < 0 || i > MAX_HEADER_BYTES) throw new CorruptError();
  let header: unknown;
  try {
    header = JSON.parse(td.decode(plain.subarray(0, i)));
  } catch {
    throw new CorruptError();
  }
  if (typeof header !== "object" || header === null || Array.isArray(header)) throw new CorruptError();
  const h = header as Record<string, unknown>;
  const out: Content = { text: td.decode(plain.subarray(i + 1)) };
  if (typeof h.title === "string" && validTitle(h.title)) out.title = h.title;
  if (typeof h.language === "string" && validLanguage(h.language)) out.language = h.language;
  return out;
}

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

/**
 * Compress + encrypt. Empty password = none. Format v2 when a title or a language is
 * given, v1 otherwise. salt/iv overridable for tests only.
 */
export async function encrypt(
  key: Bytes,
  text: string,
  opts: { password?: string; burn?: boolean; title?: string; language?: string; salt?: Bytes; iv?: Bytes } = {},
): Promise<Sealed> {
  const { version, plain } = encodeContent({ text, title: opts.title, language: opts.language });
  const flags: Flags = { burn: !!opts.burn, password: !!opts.password, version };
  const salt = opts.salt ?? randomBytes(16);
  const iv = opts.iv ?? randomBytes(12);
  const ek = await deriveKey(key, salt, opts.password ?? "", flags.password);
  const packed = await pipe(plain, new CompressionStream("deflate-raw"));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(flags) }, ek, packed));
  return { ciphertext: ct, iv, salt, flags };
}

/** Authenticate, decrypt and decompress; returns the text only. Throws DecryptError on wrong key/password/tampering. */
export async function decrypt(key: Bytes, s: Sealed, password = "", limit = MAX_PLAINTEXT): Promise<string> {
  return (await decryptContent(key, s, password, limit)).text;
}

/** decrypt, with the metadata. The version comes from s.flags (as returned by the server). */
export async function decryptContent(key: Bytes, s: Sealed, password = "", limit = MAX_PLAINTEXT): Promise<Content> {
  const version = s.flags.version ?? 1;
  if (!supportedVersion(version)) throw new Error(`Unsupported paste version ${version}.`);
  const ek = await deriveKey(key, s.salt, password, s.flags.password);
  let packed: Bytes;
  try {
    packed = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: s.iv, additionalData: aad(s.flags) }, ek, s.ciphertext),
    );
  } catch {
    throw new DecryptError();
  }
  return decodeContent(version, await pipe(packed, new DecompressionStream("deflate-raw"), limit));
}
