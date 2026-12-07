// retyc-paste crypto formats v1 and v2 (docs/SPEC.md §2), WebCrypto and
// CompressionStream("deflate-raw") only: runs in browsers, Node >= 20.12, Bun and Deno.
import { CorruptError, DecryptError, PasswordRequiredError } from "./errors.js";

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** PBKDF2-HMAC-SHA256 iterations for password-protected pastes. */
export const PBKDF2_ITERATIONS = 600_000;
/** Default cap on the decompressed plaintext, in bytes (decompression bomb guard). */
export const MAX_PLAINTEXT = 16 * 1024 * 1024;
/** Paste key size in bytes. */
export const KEY_SIZE = 32;
/** Maximum title size in UTF-8 bytes (format v2). */
export const MAX_TITLE_BYTES = 256;
/** Maximum v2 header size in bytes, without the newline. */
export const MAX_HEADER_BYTES = 4096;
const HKDF_INFO = "retyc-paste/v1/enc";

/** A Uint8Array backed by an ArrayBuffer (what WebCrypto accepts). */
export type Bytes = Uint8Array<ArrayBuffer>;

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

/** An encrypted paste, binary form. */
export interface Sealed {
  ciphertext: Uint8Array;
  iv: Uint8Array;
  salt: Uint8Array;
  flags: Flags;
}

const LANGUAGE_RE = /^[a-z0-9][a-z0-9+#._-]{0,31}$/;
/** Control and bidirectional formatting characters, refused in titles (SPEC §2). */
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

export const MSG_BAD_TITLE = `The title must be one line of at most ${MAX_TITLE_BYTES} bytes (UTF-8), without control characters.`;
export const MSG_BAD_LANGUAGE = "The language must match ^[a-z0-9][a-z0-9+#._-]{0,31}$ (e.g. go, python, plaintext).";

/** Reports whether t is a valid v2 title: 1 to 256 UTF-8 bytes, no control or bidi character. */
export const validTitle = (t: string): boolean => t !== "" && te.encode(t).length <= MAX_TITLE_BYTES && !CONTROL_RE.test(t);
/** Reports whether l is a valid v2 language, e.g. "go", "c++", "plaintext". */
export const validLanguage = (l: string): boolean => LANGUAGE_RE.test(l);
/** Reports whether this library can decrypt the format version v. */
export const supportedVersion = (v: number): boolean => v === 1 || v === 2;

/** Copies into a fresh ArrayBuffer-backed array (WebCrypto refuses SharedArrayBuffer views). */
const own = (b: Uint8Array): Bytes => new Uint8Array(b);

/** base64url without padding (RFC 4648 §5). */
export function b64uEncode(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Decodes base64url without padding; throws on any other character. */
export function b64uDecode(s: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("invalid base64url");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Encodes a paste key for the share URL fragment (43 chars). */
export const encodeKey = (key: Uint8Array): string => b64uEncode(key);

/** Decodes a paste key from a share URL fragment; throws if it is not 32 bytes of base64url. */
export function decodeKey(s: string): Bytes {
  const k = b64uDecode(s);
  if (k.length !== KEY_SIZE) throw new Error("invalid key");
  return k;
}

export function randomBytes(n: number): Bytes {
  return crypto.getRandomValues(new Uint8Array(n));
}

/** A new random paste key. */
export const newKey = (): Bytes => randomBytes(KEY_SIZE);

/** The additional authenticated data, `retyc-paste:v<version>:<burn>:<password>`. */
export const aad = (f: Flags): Bytes => te.encode(`retyc-paste:v${f.version ?? 1}:${f.burn ? 1 : 0}:${f.password ? 1 : 0}`);

/** Encodes the plaintext: the text alone (v1), or a JSON header line then the text (v2). */
function encodeContent(c: Content): { version: number; plain: Bytes } {
  const title = c.title ?? "";
  const language = c.language ?? "";
  if (title && !validTitle(title)) throw new Error(MSG_BAD_TITLE);
  if (language && !validLanguage(language)) throw new Error(MSG_BAD_LANGUAGE);
  if (!title && !language) return { version: 1, plain: te.encode(c.text) };
  const header: Record<string, string> = {};
  if (title) header.title = title;
  if (language) header.language = language;
  return { version: 2, plain: te.encode(JSON.stringify(header) + "\n" + c.text) };
}

function utf8(b: Uint8Array): string {
  try {
    return td.decode(b);
  } catch {
    throw new CorruptError();
  }
}

/** Decodes a decompressed plaintext; invalid metadata values are dropped (SPEC §2). */
function decodeContent(version: number, plain: Bytes): Content {
  if (version === 1) return { text: utf8(plain) };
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
  const out: Content = { text: utf8(plain.subarray(i + 1)) };
  if (typeof h.title === "string" && validTitle(h.title)) out.title = h.title;
  if (typeof h.language === "string" && validLanguage(h.language)) out.language = h.language;
  return out;
}

async function deriveKey(key: Uint8Array, salt: Bytes, password: string, hasPassword: boolean): Promise<CryptoKey> {
  if (key.length !== KEY_SIZE) throw new Error("invalid key");
  let ikm: Bytes = own(key);
  if (hasPassword) {
    if (!password) throw new PasswordRequiredError();
    const base = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
    const p = new Uint8Array(
      await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, base, 256),
    );
    const k = ikm;
    ikm = new Uint8Array(64);
    ikm.set(k);
    ikm.set(p, KEY_SIZE);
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

class PlaintextTooLarge extends Error {}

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
      await reader.cancel().catch(() => {});
      throw new PlaintextTooLarge(`plaintext too large (over ${limit} bytes)`);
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

export interface EncryptOptions {
  /** Empty or absent: no password. */
  password?: string;
  burn?: boolean;
  /** Optional title or file name (format v2). */
  title?: string;
  /** Optional syntax for highlighting (format v2). */
  language?: string;
  /** For tests only: fixed salt (16 bytes). */
  salt?: Uint8Array;
  /** For tests only: fixed IV (12 bytes). */
  iv?: Uint8Array;
}

/**
 * Compresses and encrypts text with key. Format v2 when a title or a language is
 * given, v1 otherwise. Throws on an invalid title or language.
 */
export async function encrypt(key: Uint8Array, text: string, opts: EncryptOptions = {}): Promise<Sealed> {
  const { version, plain } = encodeContent({ text, title: opts.title, language: opts.language });
  const flags: Flags = { burn: !!opts.burn, password: !!opts.password, version };
  const salt = opts.salt ? own(opts.salt) : randomBytes(16);
  const iv = opts.iv ? own(opts.iv) : randomBytes(12);
  const ek = await deriveKey(key, salt, opts.password ?? "", flags.password);
  const packed = await pipe(plain, new CompressionStream("deflate-raw"));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(flags) }, ek, packed));
  return { ciphertext: ct, iv, salt, flags };
}

/**
 * Authenticates, decrypts and decompresses; returns the text and its metadata.
 * The version comes from s.flags (as returned by the server). Throws
 * DecryptError on a wrong key/password or tampering, PasswordRequiredError if
 * the paste has a password and none is given, CorruptError on a malformed
 * plaintext, a plain Error over the decompression limit.
 */
export async function decryptContent(key: Uint8Array, s: Sealed, password = "", limit = MAX_PLAINTEXT): Promise<Content> {
  const version = s.flags.version ?? 1;
  if (!supportedVersion(version)) throw new Error(`unsupported paste version ${version}`);
  const ek = await deriveKey(key, own(s.salt), password, s.flags.password);
  let packed: Bytes;
  try {
    packed = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: own(s.iv), additionalData: aad(s.flags) }, ek, own(s.ciphertext)),
    );
  } catch {
    throw new DecryptError();
  }
  let plain: Bytes;
  try {
    plain = await pipe(packed, new DecompressionStream("deflate-raw"), limit);
  } catch (err) {
    if (err instanceof PlaintextTooLarge) throw new Error(err.message);
    throw new CorruptError();
  }
  return decodeContent(version, plain);
}

/** decryptContent returning the text only. */
export async function decrypt(key: Uint8Array, s: Sealed, password = "", limit = MAX_PLAINTEXT): Promise<string> {
  return (await decryptContent(key, s, password, limit)).text;
}
