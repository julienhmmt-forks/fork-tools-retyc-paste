// REST client for retyc-paste (docs/SPEC.md §4). Pastes are encrypted and
// decrypted locally: the key never leaves the process (it only appears in the
// share URL fragment, which is never sent).
import { b64uDecode, b64uEncode, type Content, decryptContent, encrypt, MAX_PLAINTEXT, newKey, supportedVersion } from "./crypto.js";
import { ApiError, CorruptError, DecryptError, ForeignServerError, PasswordRequiredError, TooLargeError } from "./errors.js";
import { normalizeBaseURL, parseHTTPURL, parseShareURL, shareURL, type ShareURL, validID } from "./shareurl.js";

/** Version of this library. */
export const VERSION = "0.1.0";
/** The public instance, used when no server is given. */
export const DEFAULT_SERVER = "https://paste.retyc.com";
/** User-Agent sent when none is configured (browsers may ignore it). */
export const DEFAULT_USER_AGENT = `retyc-paste-js-client/${VERSION}`;
/** Default timeout of one request, in milliseconds. */
export const DEFAULT_TIMEOUT_MS = 30_000;
/** Cap on API response bodies, in bytes. */
const MAX_RESPONSE = 64 * 1024 * 1024;

export interface ClientOptions {
  /** fetch implementation (default: the global fetch). Redirects are never followed. */
  fetch?: typeof fetch;
  /** User-Agent header; "" sends none. Default DEFAULT_USER_AGENT. */
  userAgent?: string;
  /** Timeout of each request in milliseconds; 0 disables. Default 30000. */
  timeoutMs?: number;
}

export interface RequestOptions {
  signal?: AbortSignal;
}

/** Public server configuration (GET /api/v1/config). */
export interface ServerConfig {
  version: string;
  /** Maximum paste size in bytes. */
  maxSize: number;
  /** Accepted expirations, e.g. ["5m", "1h", "1d", "1w", "1mo"]. */
  expirations: string[];
  defaultExpiration: string;
  /** Whether "never" is accepted as an expiration. */
  allowNever: boolean;
  allowServerEncryption: boolean;
}

export interface CreateOptions extends RequestOptions {
  /** One of the server's expirations, e.g. "1d", or "never" if allowed. Default: the server's. */
  expiresIn?: string;
  /** Destroy the paste on its first read. */
  burnAfterReading?: boolean;
  /** Optional password, needed on top of the key to read the paste. */
  password?: string;
  /** Optional title or file name, e.g. "main.go" (encrypted, format v2). */
  title?: string;
  /** Optional syntax for highlighting, e.g. "go", "diff", "plaintext" (encrypted, format v2). */
  language?: string;
}

/** A newly created paste. */
export interface Created {
  id: string;
  /** Share URL including the #key fragment, built from this client's base URL. */
  url: string;
  /** Secret that allows deleting the paste; returned only once. */
  deleteToken: string;
  /** null when the paste never expires. */
  expiresAt: Date | null;
}

/** Public metadata of a paste (GET /api/v1/pastes/{id}/meta). */
export interface PasteMeta {
  id: string;
  /** Crypto format version, 1 or 2. */
  version: number;
  password: boolean;
  burnAfterReading: boolean;
  createdAt: Date;
  expiresAt: Date | null;
}

/** A paste as returned by the server, still encrypted (base64url fields). */
export interface EncryptedPaste extends PasteMeta {
  ciphertext: string;
  iv: string;
  salt: string;
}

export interface GetOptions extends RequestOptions {
  /** Password, for password-protected pastes. */
  password?: string;
}

/** A decrypted paste. */
export interface Paste {
  id: string;
  text: string;
  title?: string;
  language?: string;
  burnAfterReading: boolean;
  createdAt: Date;
  expiresAt: Date | null;
}

type JSONObject = Record<string, unknown>;

interface DoOptions {
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal | undefined;
}

function invalid(what: string): Error {
  return new Error(`invalid server response (${what})`);
}

function str(o: JSONObject, k: string, def?: string): string {
  const v = o[k] ?? def;
  if (typeof v !== "string") throw invalid(k);
  return v;
}

function bool(o: JSONObject, k: string, def?: boolean): boolean {
  const v = o[k] ?? def;
  if (typeof v !== "boolean") throw invalid(k);
  return v;
}

function int(o: JSONObject, k: string, def?: number): number {
  const v = o[k] ?? def;
  if (typeof v !== "number" || !Number.isSafeInteger(v)) throw invalid(k);
  return v;
}

function date(o: JSONObject, k: string): Date {
  const d = new Date(str(o, k));
  if (Number.isNaN(d.getTime())) throw invalid(k);
  return d;
}

function optDate(o: JSONObject, k: string): Date | null {
  return o[k] == null ? null : date(o, k);
}

function parseMeta(o: JSONObject): PasteMeta {
  return {
    id: str(o, "id"),
    version: int(o, "version", 1),
    password: bool(o, "password"),
    burnAfterReading: bool(o, "burn_after_reading"),
    createdAt: date(o, "created_at"),
    expiresAt: optDate(o, "expires_at"),
  };
}

async function readLimited(res: Response, limit: number): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      await reader.cancel().catch(() => {});
      throw new Error(`server response too large (over ${limit} bytes)`);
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

function anySignal(signals: AbortSignal[]): AbortSignal | undefined {
  if (signals.length <= 1) return signals[0];
  if (typeof AbortSignal.any === "function") return AbortSignal.any(signals);
  const ctl = new AbortController();
  for (const s of signals) {
    if (s.aborted) {
      ctl.abort(s.reason);
      break;
    }
    s.addEventListener("abort", () => ctl.abort(s.reason), { once: true });
  }
  return ctl.signal;
}

/**
 * Decrypts a paste fetched with Client.fetch, with the key from its share URL
 * and the password (empty if none). The AAD is rebuilt from the flags returned
 * by the server.
 */
export async function decryptPaste(p: EncryptedPaste, key: Uint8Array, password = ""): Promise<Content> {
  if (!supportedVersion(p.version)) throw new Error(`unsupported paste version ${p.version}`);
  if (p.password && password === "") throw new PasswordRequiredError();
  let ciphertext: Uint8Array, iv: Uint8Array, salt: Uint8Array;
  try {
    ciphertext = b64uDecode(p.ciphertext);
    iv = b64uDecode(p.iv);
    salt = b64uDecode(p.salt);
  } catch {
    throw new CorruptError("invalid paste encoding");
  }
  return decryptContent(
    key,
    { ciphertext, iv, salt, flags: { burn: p.burnAfterReading, password: p.password, version: p.version } },
    password,
    MAX_PLAINTEXT,
  );
}

/** A client for one retyc-paste server. */
export class Client {
  /** Server base URL, normalised (no trailing slash). */
  readonly baseURL: string;
  readonly #fetch: typeof fetch | undefined;
  readonly #userAgent: string;
  readonly #timeoutMs: number;
  #maxSize = 0; // server max_size, 0 until fetched

  /** Throws if baseURL is not an http(s) URL. */
  constructor(baseURL: string = DEFAULT_SERVER, opts: ClientOptions = {}) {
    this.baseURL = normalizeBaseURL(baseURL);
    this.#fetch = opts.fetch;
    this.#userAgent = opts.userAgent ?? DEFAULT_USER_AGENT;
    this.#timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async #do(method: string, path: string, opts: DoOptions): Promise<unknown> {
    const headers: Record<string, string> = { Accept: "application/json", ...opts.headers };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    if (this.#userAgent) headers["User-Agent"] = this.#userAgent;
    const signals: AbortSignal[] = [];
    if (opts.signal) signals.push(opts.signal);
    if (this.#timeoutMs > 0) signals.push(AbortSignal.timeout(this.#timeoutMs));
    const signal = anySignal(signals);
    const doFetch = this.#fetch ?? globalThis.fetch;
    let res: Response;
    try {
      res = await doFetch(this.baseURL + path, {
        method,
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        // The server never redirects its API, and following a redirect could
        // send the request to another host.
        redirect: "manual",
        cache: "no-store",
        credentials: "omit",
        signal,
      });
    } catch (err) {
      if (signal?.aborted) throw signal.reason ?? err;
      throw new ApiError(0, "network", `network error: ${err instanceof Error ? err.message : String(err)}`, 0, { cause: err });
    }
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel().catch(() => {});
      throw new ApiError(res.status, "redirect", "unexpected redirect from the server (not followed)");
    }
    const data = await readLimited(res, MAX_RESPONSE);
    if (res.status >= 400 || res.status < 200) {
      let code = "http_error";
      let message = res.statusText || `HTTP ${res.status}`;
      try {
        const env = JSON.parse(new TextDecoder().decode(data)) as { error?: { code?: unknown; message?: unknown } };
        if (typeof env?.error?.code === "string" && env.error.code !== "") {
          code = env.error.code;
          message = typeof env.error.message === "string" ? env.error.message : code;
        }
      } catch {
        // Not a JSON error envelope: keep the status text.
      }
      const ra = res.headers.get("Retry-After")?.trim() ?? "";
      throw new ApiError(res.status, code, message, /^\d+$/.test(ra) ? Number(ra) : 0);
    }
    if (res.status === 204 || data.length === 0) return undefined;
    let out: unknown;
    try {
      out = JSON.parse(new TextDecoder().decode(data));
    } catch {
      throw invalid("not JSON");
    }
    if (typeof out !== "object" || out === null || Array.isArray(out)) throw invalid("not an object");
    return out;
  }

  async #json(method: string, path: string, opts: DoOptions): Promise<JSONObject> {
    const out = await this.#do(method, path, opts);
    if (out === undefined) throw invalid("empty body");
    return out as JSONObject;
  }

  /** Fetches the server configuration. */
  async config(opts: RequestOptions = {}): Promise<ServerConfig> {
    const o = await this.#json("GET", "/api/v1/config", { signal: opts.signal });
    const exp = o.expirations;
    if (!Array.isArray(exp) || !exp.every((e) => typeof e === "string")) throw invalid("expirations");
    const cfg: ServerConfig = {
      // Lenient like the Go client: a field an older or newer server leaves out gets its zero value.
      version: str(o, "version", ""),
      maxSize: int(o, "max_size", 0),
      expirations: exp as string[],
      defaultExpiration: str(o, "default_expiration", ""),
      allowNever: bool(o, "allow_never", false),
      allowServerEncryption: bool(o, "allow_server_encryption", false),
    };
    if (cfg.maxSize > 0) this.#maxSize = cfg.maxSize;
    return cfg;
  }

  /** The server's max_size, fetched once; 0 when it cannot be read (the server still enforces its limit). */
  async #serverMaxSize(signal?: AbortSignal): Promise<number> {
    if (this.#maxSize <= 0) {
      try {
        await this.config({ signal });
      } catch {
        // Best effort.
      }
    }
    return this.#maxSize;
  }

  /**
   * Encrypts text locally and uploads it. Text over the server's max_size in
   * UTF-8 bytes is refused with TooLargeError, like the web UI: the server only
   * bounds the ciphertext, so the limit would otherwise depend on how well the
   * text compresses.
   */
  async create(text: string, opts: CreateOptions = {}): Promise<Created> {
    const limit = await this.#serverMaxSize(opts.signal);
    if (limit > 0) {
      const size = new TextEncoder().encode(text).length;
      if (size > limit) throw new TooLargeError(size, limit);
    }
    const key = newKey();
    const sealed = await encrypt(key, text, {
      password: opts.password,
      burn: opts.burnAfterReading,
      title: opts.title,
      language: opts.language,
    });
    const version = sealed.flags.version ?? 1;
    const body: Record<string, unknown> = {};
    // Omitted for v1: older servers refuse the field.
    if (version !== 1) body.version = version;
    Object.assign(body, {
      ciphertext: b64uEncode(sealed.ciphertext),
      iv: b64uEncode(sealed.iv),
      salt: b64uEncode(sealed.salt),
      password: sealed.flags.password,
      burn_after_reading: sealed.flags.burn,
    });
    if (opts.expiresIn) body.expires_in = opts.expiresIn;
    const o = await this.#json("POST", "/api/v1/pastes", { body, signal: opts.signal });
    const id = o.id;
    if (typeof id !== "string" || !validID(id)) throw invalid("id");
    // The share URL is built from the configured base URL, never from the
    // server-supplied "url": a hostile or misconfigured server must not be
    // able to point users (or the key) elsewhere.
    return {
      id,
      url: shareURL(this.baseURL, id, key),
      deleteToken: str(o, "delete_token"),
      expiresAt: optDate(o, "expires_at"),
    };
  }

  /** Fetches the metadata of a paste. It never consumes the paste. */
  async meta(id: string, opts: RequestOptions = {}): Promise<PasteMeta> {
    const m = parseMeta(await this.#json("GET", `/api/v1/pastes/${encodeURIComponent(id)}/meta`, { signal: opts.signal }));
    if (m.id !== id) throw new Error("the server returned another paste");
    return m;
  }

  /**
   * Downloads an encrypted paste. Burn-after-reading pastes are destroyed on
   * the server by this call: use meta first to ask for user intent. Decrypt it
   * with decryptPaste.
   */
  async fetch(id: string, opts: RequestOptions = {}): Promise<EncryptedPaste> {
    const o = await this.#json("GET", `/api/v1/pastes/${encodeURIComponent(id)}`, { signal: opts.signal });
    const p: EncryptedPaste = { ...parseMeta(o), ciphertext: str(o, "ciphertext"), iv: str(o, "iv"), salt: str(o, "salt") };
    if (p.id !== id) throw new Error("the server returned another paste");
    return p;
  }

  /**
   * Fetches and decrypts the paste at shareURL from this client's server.
   * A URL pointing to another server fails with ForeignServerError: build a
   * Client for that server explicitly if you trust it. The metadata is read
   * first, so a missing password is reported (PasswordRequiredError) before the
   * read that would destroy a burn-after-reading paste.
   */
  async get(shareURLString: string, opts: GetOptions = {}): Promise<Paste> {
    const su = parseShareURL(shareURLString);
    if (!this.sameServer(su)) {
      throw new ForeignServerError(su.base, `share URL does not point to the configured server: only ${this.baseURL} is allowed`);
    }
    const password = opts.password ?? "";
    const m = await this.meta(su.id, { signal: opts.signal });
    if (m.password && password === "") {
      throw new PasswordRequiredError("password required: call again with the password (the paste was not read)");
    }
    // Checked before the read too: an unreadable burn-after-reading paste must not be consumed.
    if (!supportedVersion(m.version)) throw new Error(`unsupported paste version ${m.version} (the paste was not read)`);
    const p = await this.fetch(su.id, { signal: opts.signal });
    let c: Content;
    try {
      c = await decryptPaste(p, su.key, password);
    } catch (err) {
      if (p.burnAfterReading && err instanceof Error) {
        const msg = `${err.message} (this burn-after-reading paste was destroyed by the read)`;
        if (err instanceof DecryptError) throw new DecryptError(msg);
        if (err instanceof PasswordRequiredError) throw new PasswordRequiredError(msg);
        if (err instanceof CorruptError) throw new CorruptError(msg);
        throw new Error(msg, { cause: err });
      }
      throw err;
    }
    const out: Paste = {
      id: p.id,
      text: c.text,
      burnAfterReading: p.burnAfterReading,
      createdAt: p.createdAt,
      expiresAt: p.expiresAt,
    };
    if (c.title !== undefined) out.title = c.title;
    if (c.language !== undefined) out.language = c.language;
    return out;
  }

  /** Deletes a paste with its delete token. A wrong token gets a 404 ApiError. */
  async delete(id: string, deleteToken: string, opts: RequestOptions = {}): Promise<void> {
    await this.#do("DELETE", `/api/v1/pastes/${encodeURIComponent(id)}`, {
      headers: { "X-Delete-Token": deleteToken },
      signal: opts.signal,
    });
  }

  /** Reports whether the share URL points to this client's server (same scheme, host and path prefix). */
  sameServer(u: ShareURL): boolean {
    const a = parseHTTPURL(u.base);
    const b = parseHTTPURL(this.baseURL);
    if (!a || !b) return false;
    return (
      a.protocol === b.protocol &&
      a.host.toLowerCase() === b.host.toLowerCase() &&
      a.pathname.replace(/\/+$/, "") === b.pathname.replace(/\/+$/, "")
    );
  }
}
