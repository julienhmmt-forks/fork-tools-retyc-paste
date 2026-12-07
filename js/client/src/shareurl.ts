// Share URLs: <base>/p/<id>#<b64u(key)> (docs/SPEC.md §2).
import { decodeKey, encodeKey, KEY_SIZE, type Bytes } from "./crypto.js";
import { InvalidShareURLError } from "./errors.js";

/** A parsed share URL. */
export interface ShareURL {
  /** Server base URL, e.g. https://paste.retyc.com (a path prefix is kept, no trailing slash). */
  base: string;
  /** Paste id, 12 chars from [0-9A-Za-z]. */
  id: string;
  /** Paste key, 32 bytes. Never sent to the server. */
  key: Bytes;
}

const ID_RE = /^[0-9A-Za-z]{12}$/;

/** Reports whether id is a valid paste id (12 chars from [0-9A-Za-z]). */
export const validID = (id: string): boolean => ID_RE.test(id);

/** Parses an http(s) URL; null when invalid, not http(s) or without host. */
export function parseHTTPURL(raw: string): URL | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if ((u.protocol !== "http:" && u.protocol !== "https:") || u.host === "") return null;
  return u;
}

/**
 * Normalises a server base URL: http(s) only, no credentials, query nor
 * fragment, no trailing slash. A path prefix is kept (instance under a sub-path).
 * Throws on an invalid URL.
 */
export function normalizeBaseURL(raw: string): string {
  const u = parseHTTPURL(raw.trim());
  if (!u || u.username !== "" || u.password !== "") throw new Error("invalid server URL (expected http(s)://host, without credentials)");
  return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}`;
}

/** Builds the share URL of paste id on the server at base. Throws on an invalid id or key. */
export function shareURL(base: string, id: string, key: Uint8Array): string {
  if (!validID(id)) throw new Error(`invalid paste id ${JSON.stringify(id)}`);
  if (key.length !== KEY_SIZE) throw new Error("invalid key");
  return `${normalizeBaseURL(base)}/p/${id}#${encodeKey(key)}`;
}

/**
 * Parses https://host/p/<id>#<key>. A path prefix before /p/ is kept in base,
 * for instances served under a sub-path. Throws InvalidShareURLError.
 */
export function parseShareURL(raw: string): ShareURL {
  const u = parseHTTPURL(raw.trim());
  if (!u) throw new InvalidShareURLError("invalid share URL (expected https://host/p/<id>#<key>)"); // never echo it: it holds the key
  const i = u.pathname.lastIndexOf("/p/");
  if (i < 0) throw new InvalidShareURLError("not a paste URL (expected https://host/p/<id>#<key>)");
  const id = u.pathname.slice(i + 3);
  if (!validID(id)) throw new InvalidShareURLError("invalid paste id (expected 12 letters or digits)"); // the path may hold the key
  const fragment = u.hash.slice(1);
  if (fragment === "") throw new InvalidShareURLError("the share URL has no #key fragment");
  let key: Bytes;
  try {
    key = decodeKey(fragment);
  } catch {
    throw new InvalidShareURLError("invalid key in the share URL fragment");
  }
  return { base: `${u.protocol}//${u.host}${u.pathname.slice(0, i)}`, id, key };
}
