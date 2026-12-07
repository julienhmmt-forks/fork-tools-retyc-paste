import { describe, expect, test } from "bun:test";
import pkg from "../package.json";
import {
  ApiError,
  b64uEncode,
  Client,
  type ClientOptions,
  decodeKey,
  DecryptError,
  decryptPaste,
  encodeKey,
  encrypt,
  ForeignServerError,
  InvalidShareURLError,
  isNotFound,
  newKey,
  PasswordRequiredError,
  TooLargeError,
  VERSION,
} from "../src/index.js";

const BASE = "https://paste.retyc.com";
const ID = "AbC123xYz789";
const CREATED_AT = "2026-12-01T10:00:00Z";
const EXPIRES_AT = "2026-12-02T10:00:00Z";

interface Call {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: unknown;
  redirect: RequestRedirect | undefined;
}

type Handler = (c: Call) => Response | Promise<Response>;

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });

const config = (maxSize = 131072) => ({
  version: "1.2.3",
  max_size: maxSize,
  expirations: ["5m", "1h", "1d"],
  default_expiration: "1d",
  allow_never: false,
  allow_server_encryption: true,
});

/** A client whose fetch routes "METHOD /path" to handlers and records every call. */
function mock(routes: Record<string, Handler>, base = BASE, opts: ClientOptions = {}) {
  const calls: Call[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const headers = Object.fromEntries(new Headers(init?.headers).entries());
    const call: Call = {
      method: init?.method ?? "GET",
      url,
      headers,
      body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
      redirect: init?.redirect,
    };
    calls.push(call);
    const path = new URL(url).pathname;
    const h = routes[`${call.method} ${path}`];
    if (!h) return json(404, { error: { code: "not_found", message: "paste not found" } });
    return h(call);
  }) as typeof globalThis.fetch;
  return { client: new Client(base, { fetch, ...opts }), calls };
}

/** Encrypts text like a client would and returns the server-side documents for it. */
async function stored(text: string, o: { password?: string; burn?: boolean; title?: string; language?: string } = {}) {
  const key = newKey();
  const s = await encrypt(key, text, o);
  const meta = {
    id: ID,
    version: s.flags.version,
    password: s.flags.password,
    burn_after_reading: s.flags.burn,
    created_at: CREATED_AT,
    expires_at: EXPIRES_AT,
  };
  const doc = { ...meta, ciphertext: b64uEncode(s.ciphertext), iv: b64uEncode(s.iv), salt: b64uEncode(s.salt) };
  return { key, meta, doc, url: `${BASE}/p/${ID}#${encodeKey(key)}` };
}

test("VERSION matches package.json", () => {
  expect(VERSION).toBe(pkg.version);
});

describe("config", () => {
  test("maps fields to camelCase", async () => {
    const { client, calls } = mock({ "GET /api/v1/config": () => json(200, config()) });
    expect(await client.config()).toEqual({
      version: "1.2.3",
      maxSize: 131072,
      expirations: ["5m", "1h", "1d"],
      defaultExpiration: "1d",
      allowNever: false,
      allowServerEncryption: true,
    });
    expect(calls[0]!.url).toBe(`${BASE}/api/v1/config`);
    expect(calls[0]!.headers.accept).toBe("application/json");
    expect(calls[0]!.headers["user-agent"]).toBe(`retyc-paste-js-client/${VERSION}`);
    expect(calls[0]!.redirect).toBe("manual");
  });

  test("custom and empty user agent", async () => {
    const custom = mock({ "GET /api/v1/config": () => json(200, config()) }, BASE, { userAgent: "my-tool/1.0" });
    await custom.client.config();
    expect(custom.calls[0]!.headers["user-agent"]).toBe("my-tool/1.0");
    const none = mock({ "GET /api/v1/config": () => json(200, config()) }, BASE, { userAgent: "" });
    await none.client.config();
    expect(none.calls[0]!.headers["user-agent"]).toBeUndefined();
  });

  test("rejects a malformed response", async () => {
    const { client } = mock({ "GET /api/v1/config": () => json(200, { ...config(), max_size: "big" }) });
    await expect(client.config()).rejects.toThrow("invalid server response (max_size)");
  });

  test("missing fields get their zero value, like Go", async () => {
    const { client } = mock({ "GET /api/v1/config": () => json(200, { expirations: ["1h"] }) });
    expect(await client.config()).toEqual({
      version: "",
      maxSize: 0,
      expirations: ["1h"],
      defaultExpiration: "",
      allowNever: false,
      allowServerEncryption: false,
    });
  });
});

describe("create", () => {
  const created = (body: Record<string, unknown> = {}) =>
    json(201, {
      id: ID,
      url: `https://evil.example.com/p/${ID}`,
      delete_token: "tok",
      expires_at: EXPIRES_AT,
      server_encrypted: false,
      ...body,
    });

  test("v1 body omits version; url built from our base, not the server's", async () => {
    const { client, calls } = mock(
      { "GET /api/v1/config": () => json(200, config()), "POST /api/v1/pastes": () => created() },
      "https://paste.retyc.com/",
    );
    const c = await client.create("hello", { expiresIn: "1h", burnAfterReading: true });
    const post = calls.find((x) => x.method === "POST")!;
    expect(post.url).toBe(`${BASE}/api/v1/pastes`);
    expect(post.headers["content-type"]).toBe("application/json");
    const body = post.body as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(["burn_after_reading", "ciphertext", "expires_in", "iv", "password", "salt"]);
    expect(body).toMatchObject({ password: false, burn_after_reading: true, expires_in: "1h" });
    expect(c.id).toBe(ID);
    expect(c.deleteToken).toBe("tok");
    expect(c.expiresAt).toEqual(new Date(EXPIRES_AT));
    expect(c.url.startsWith(`${BASE}/p/${ID}#`)).toBe(true);
    expect(c.url).not.toContain("evil");

    // The share URL decrypts what was uploaded.
    const key = c.url.split("#")[1]!;
    const doc = {
      id: ID,
      version: 1,
      ciphertext: body.ciphertext as string,
      iv: body.iv as string,
      salt: body.salt as string,
      password: false,
      burnAfterReading: true,
      createdAt: new Date(),
      expiresAt: null,
    };
    expect(await decryptPaste(doc, decodeKey(key))).toEqual({ text: "hello" });
  });

  test("v2 body carries version, password flag; no expires_in when unset; never = null", async () => {
    const { client, calls } = mock({
      "GET /api/v1/config": () => json(200, config()),
      "POST /api/v1/pastes": () => created({ expires_at: null }),
    });
    // Spaces and dots are not in the base64url alphabet: the random ciphertext cannot contain these by chance.
    const c = await client.create("x", { title: "main.go", language: "go", password: "correct horse battery" });
    const body = calls.find((x) => x.method === "POST")!.body as Record<string, unknown>;
    expect(body.version).toBe(2);
    expect(body.password).toBe(true);
    expect(body.burn_after_reading).toBe(false);
    expect("expires_in" in body).toBe(false);
    expect(JSON.stringify(body)).not.toContain("main.go");
    expect(JSON.stringify(body)).not.toContain("correct horse battery");
    expect(c.expiresAt).toBeNull();
  });

  test("refuses text over max_size before encrypting, config fetched once", async () => {
    const { client, calls } = mock({
      "GET /api/v1/config": () => json(200, config(10)),
      "POST /api/v1/pastes": () => created(),
    });
    const err = await client.create("é".repeat(6)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TooLargeError);
    expect(err).toMatchObject({ size: 12, limit: 10 });
    await client.create("é".repeat(5));
    expect(calls.filter((x) => x.url.endsWith("/config"))).toHaveLength(1);
    expect(calls.filter((x) => x.method === "POST")).toHaveLength(1);
  });

  test("proceeds when the config cannot be read", async () => {
    const { client } = mock({
      "GET /api/v1/config": () => json(500, { error: { code: "internal", message: "boom" } }),
      "POST /api/v1/pastes": () => created(),
    });
    expect((await client.create("x")).id).toBe(ID);
  });

  test("rejects an invalid id in the response", async () => {
    const { client } = mock({
      "GET /api/v1/config": () => json(200, config()),
      "POST /api/v1/pastes": () => created({ id: "../../evil" }),
    });
    await expect(client.create("x")).rejects.toThrow("invalid server response (id)");
  });

  test("invalid title is refused", async () => {
    const { client } = mock({ "GET /api/v1/config": () => json(200, config()), "POST /api/v1/pastes": () => created() });
    await expect(client.create("x", { title: "a\nb" })).rejects.toThrow("title");
  });
});

describe("errors", () => {
  test("ApiError mapping with Retry-After", async () => {
    const { client } = mock({
      "GET /api/v1/config": () =>
        json(429, { error: { code: "rate_limited", message: "too many requests" } }, { "Retry-After": "42" }),
    });
    const err = await client.config().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 429, code: "rate_limited", message: "too many requests", retryAfter: 42 });
  });

  test("non-JSON error keeps the status", async () => {
    const { client } = mock({ "GET /api/v1/config": () => new Response("<html>bad gateway</html>", { status: 502, statusText: "Bad Gateway" }) });
    const err = await client.config().catch((e: unknown) => e);
    expect(err).toMatchObject({ status: 502, code: "http_error", message: "Bad Gateway", retryAfter: 0 });
  });

  test("404 is isNotFound", async () => {
    const { client } = mock({});
    const err = await client.meta(ID).catch((e: unknown) => e);
    expect(isNotFound(err)).toBe(true);
    expect(isNotFound(new Error("x"))).toBe(false);
  });

  test("redirects are refused, never followed", async () => {
    const { client } = mock({
      "GET /api/v1/config": () => new Response(null, { status: 302, headers: { Location: "https://evil.example.com/" } }),
    });
    const err = await client.config().catch((e: unknown) => e);
    expect(err).toMatchObject({ status: 302, code: "redirect" });
  });

  test("network error", async () => {
    const fetch = (async () => {
      throw new TypeError("fetch failed");
    }) as unknown as typeof globalThis.fetch;
    const err = await new Client(BASE, { fetch }).config().catch((e: unknown) => e);
    expect(err).toMatchObject({ status: 0, code: "network" });
  });

  test("abort signal and timeout", async () => {
    const fetch = ((_: RequestInfo | URL, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      })) as typeof globalThis.fetch;
    const ctl = new AbortController();
    const p = new Client(BASE, { fetch, timeoutMs: 0 }).config({ signal: ctl.signal });
    ctl.abort();
    expect(await p.catch((e: unknown) => (e as Error).name)).toBe("AbortError");
    const t = await new Client(BASE, { fetch, timeoutMs: 20 }).config().catch((e: unknown) => (e as Error).name);
    expect(t).toBe("TimeoutError");
  });
});

describe("meta, fetch, delete", () => {
  test("meta parses dates and never hits the read endpoint", async () => {
    const s = await stored("x", { burn: true });
    const { client, calls } = mock({ [`GET /api/v1/pastes/${ID}/meta`]: () => json(200, s.meta) });
    expect(await client.meta(ID)).toEqual({
      id: ID,
      version: 1,
      password: false,
      burnAfterReading: true,
      createdAt: new Date(CREATED_AT),
      expiresAt: new Date(EXPIRES_AT),
    });
    expect(calls.map((c) => c.url)).toEqual([`${BASE}/api/v1/pastes/${ID}/meta`]);
  });

  test("a response for another id is refused", async () => {
    const s = await stored("x");
    const { client } = mock({ [`GET /api/v1/pastes/${ID}`]: () => json(200, { ...s.doc, id: "Zzzzzzzzzzzz" }) });
    await expect(client.fetch(ID)).rejects.toThrow("another paste");
  });

  test("ids are path-escaped", async () => {
    const { client, calls } = mock({});
    await client.meta("a/b?c").catch(() => {});
    expect(calls[0]!.url).toBe(`${BASE}/api/v1/pastes/a%2Fb%3Fc/meta`);
  });

  test("delete sends the token header", async () => {
    const { client, calls } = mock({ [`DELETE /api/v1/pastes/${ID}`]: () => new Response(null, { status: 204 }) });
    await client.delete(ID, "tok");
    expect(calls[0]!.headers["x-delete-token"]).toBe("tok");
  });

  test("delete with a wrong token is a 404", async () => {
    const { client } = mock({});
    expect(isNotFound(await client.delete(ID, "bad").catch((e: unknown) => e))).toBe(true);
  });
});

describe("get", () => {
  test("reads and decrypts a v2 paste", async () => {
    const s = await stored("hello\n", { title: "notes.md", language: "markdown" });
    const { client, calls } = mock({
      [`GET /api/v1/pastes/${ID}/meta`]: () => json(200, s.meta),
      [`GET /api/v1/pastes/${ID}`]: () => json(200, s.doc),
    });
    expect(await client.get(s.url)).toEqual({
      id: ID,
      text: "hello\n",
      title: "notes.md",
      language: "markdown",
      burnAfterReading: false,
      createdAt: new Date(CREATED_AT),
      expiresAt: new Date(EXPIRES_AT),
    });
    expect(calls.map((c) => new URL(c.url).pathname)).toEqual([`/api/v1/pastes/${ID}/meta`, `/api/v1/pastes/${ID}`]);
    // The key never reaches the server.
    const key = s.url.split("#")[1]!;
    for (const c of calls) expect(JSON.stringify(c)).not.toContain(key);
  });

  test("v1 paste has no title or language keys", async () => {
    const s = await stored("plain");
    const { client } = mock({
      [`GET /api/v1/pastes/${ID}/meta`]: () => json(200, s.meta),
      [`GET /api/v1/pastes/${ID}`]: () => json(200, s.doc),
    });
    const p = await client.get(s.url);
    expect("title" in p).toBe(false);
    expect("language" in p).toBe(false);
  });

  test("foreign server is rejected without any request", async () => {
    const s = await stored("x");
    const { client, calls } = mock({});
    const err = await client.get(s.url.replace(BASE, "https://evil.example.com")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ForeignServerError);
    expect((err as ForeignServerError).server).toBe("https://evil.example.com");
    expect(calls).toHaveLength(0);
  });

  test("invalid share URL", async () => {
    const { client } = mock({});
    await expect(client.get(`${BASE}/p/${ID}`)).rejects.toBeInstanceOf(InvalidShareURLError);
  });

  test("missing password is reported before the paste is read", async () => {
    const s = await stored("secret", { password: "pw", burn: true });
    const { client, calls } = mock({
      [`GET /api/v1/pastes/${ID}/meta`]: () => json(200, s.meta),
      [`GET /api/v1/pastes/${ID}`]: () => json(200, s.doc),
    });
    const err = await client.get(s.url).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PasswordRequiredError);
    expect((err as Error).message).toContain("the paste was not read");
    expect(calls.map((c) => new URL(c.url).pathname)).toEqual([`/api/v1/pastes/${ID}/meta`]);
    expect((await client.get(s.url, { password: "pw" })).text).toBe("secret");
  });

  test("an unsupported version is reported before the paste is read", async () => {
    const s = await stored("secret", { burn: true });
    const { client, calls } = mock({
      [`GET /api/v1/pastes/${ID}/meta`]: () => json(200, { ...s.meta, version: 3 }),
      [`GET /api/v1/pastes/${ID}`]: () => json(200, { ...s.doc, version: 3 }),
    });
    await expect(client.get(s.url)).rejects.toThrow("unsupported paste version 3 (the paste was not read)");
    expect(calls.map((c) => new URL(c.url).pathname)).toEqual([`/api/v1/pastes/${ID}/meta`]);
  });

  test("wrong password on a burn paste says it was destroyed", async () => {
    const s = await stored("secret", { password: "pw", burn: true });
    const { client } = mock({
      [`GET /api/v1/pastes/${ID}/meta`]: () => json(200, s.meta),
      [`GET /api/v1/pastes/${ID}`]: () => json(200, s.doc),
    });
    const err = await client.get(s.url, { password: "nope" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DecryptError);
    expect((err as Error).message).toContain("this burn-after-reading paste was destroyed by the read");
  });

  test("wrong password on a regular paste is a plain DecryptError", async () => {
    const s = await stored("secret", { password: "pw" });
    const { client } = mock({
      [`GET /api/v1/pastes/${ID}/meta`]: () => json(200, s.meta),
      [`GET /api/v1/pastes/${ID}`]: () => json(200, s.doc),
    });
    const err = await client.get(s.url, { password: "nope" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DecryptError);
    expect((err as Error).message).not.toContain("destroyed");
  });

  test("flags flipped by the server fail decryption", async () => {
    const s = await stored("x");
    const { client } = mock({
      [`GET /api/v1/pastes/${ID}/meta`]: () => json(200, s.meta),
      [`GET /api/v1/pastes/${ID}`]: () => json(200, { ...s.doc, burn_after_reading: true }),
    });
    await expect(client.get(s.url)).rejects.toBeInstanceOf(DecryptError);
  });

  test("works on an instance under a sub-path", async () => {
    const s = await stored("sub");
    const base = "https://paste.example.com/sub";
    const { client, calls } = mock(
      {
        [`GET /sub/api/v1/pastes/${ID}/meta`]: () => json(200, s.meta),
        [`GET /sub/api/v1/pastes/${ID}`]: () => json(200, s.doc),
      },
      base + "/",
    );
    expect((await client.get(s.url.replace(BASE, base))).text).toBe("sub");
    expect(calls[0]!.url).toBe(`${base}/api/v1/pastes/${ID}/meta`);
  });
});
