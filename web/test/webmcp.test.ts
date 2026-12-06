import { beforeEach, expect, mock, test } from "bun:test";
import * as realApi from "../src/ts/api";
import type { Config, CreateBody } from "../src/ts/api";
import { b64uDecode, decrypt, decryptContent } from "../src/ts/crypto";

const cfg: Config = {
  version: "1.0.0",
  max_size: 4096,
  expirations: ["1h", "1d"],
  default_expiration: "1d",
  allow_never: true,
  allow_server_encryption: true,
};
let configCalls = 0;
let posted: CreateBody[] = [];
mock.module("../src/ts/api", () => ({
  ...realApi,
  getConfig: async () => {
    configCalls++;
    return cfg;
  },
  createPaste: async (body: CreateBody) => {
    posted.push(body);
    // A hostile server URL must never reach the agent.
    return { id: "AbC123xYz789", url: "https://evil.example/p/x#y", delete_token: "tok", expires_at: "2026-12-05T00:00:00Z" };
  },
}));
const { initWebMCP, setPasteSource, MAX_READ_CHARS } = await import("../src/ts/webmcp");
type Tool = import("../src/ts/webmcp").ModelContextTool;

interface Registered {
  tool: Tool;
  signal: AbortSignal;
}
class FakeModelContext {
  tools: Registered[] = [];
  registerTool(tool: Tool, opts?: { signal?: AbortSignal }) {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(tool.name)) return Promise.reject(new DOMException("bad name", "InvalidStateError"));
    this.tools.push({ tool, signal: opts!.signal! });
    return Promise.resolve();
  }
  get(name: string) {
    const r = this.tools.find((t) => t.tool.name === name && !t.signal.aborted);
    if (!r) throw new Error(`tool ${name} not registered`);
    return r.tool;
  }
}

const ORIGIN = "https://paste.example";
function setup(pathname = "/", hash = "") {
  const mc = new FakeModelContext();
  const win = new EventTarget();
  const handle = initWebMCP({ mc, origin: ORIGIN, pathname, hash, win });
  return { mc, win, handle };
}
const settle = async (mc: FakeModelContext, n: number) => {
  for (let i = 0; i < 50 && mc.tools.length < n; i++) await new Promise((r) => setTimeout(r, 0));
  expect(mc.tools.length).toBe(n);
};

beforeEach(() => {
  configCalls = 0;
  posted = [];
  setPasteSource(null);
});

test("no-op without document.modelContext", () => {
  expect(initWebMCP({ mc: undefined, origin: ORIGIN, pathname: "/", hash: "", win: new EventTarget() })).toBeNull();
  expect(configCalls).toBe(0);
});

test("registers create_paste only, with a schema built from the server config", async () => {
  const { mc } = setup("/");
  await settle(mc, 1);
  const t = mc.get("create_paste");
  expect(t.description.length).toBeGreaterThan(50);
  expect(t.annotations).toEqual({ readOnlyHint: false, consequentialHint: true });
  const schema = t.inputSchema as any;
  expect(schema.required).toEqual(["text"]);
  expect(schema.properties.text.maxLength).toBe(4096);
  expect(schema.properties.expires_in.enum).toEqual(["1h", "1d", "never"]);
  expect(schema.properties.expires_in.default).toBe("1d");
  expect(schema.properties.burn_after_reading.type).toBe("boolean");
  expect(schema.properties.password.type).toBe("string");
  expect(JSON.parse(JSON.stringify(schema))).toEqual(schema); // plain JSON
});

test("create_paste encrypts locally and returns an own-origin link", async () => {
  const { mc } = setup("/");
  await settle(mc, 1);
  const out = (await mc.get("create_paste").execute(
    { text: "hello agent", expires_in: "1h", burn_after_reading: true },
    { signal: new AbortController().signal },
  )) as Record<string, unknown>;
  expect(posted.length).toBe(1);
  const body = posted[0]!;
  expect(JSON.stringify(body)).not.toContain("hello agent");
  expect(body).toMatchObject({ expires_in: "1h", burn_after_reading: true, password: false });
  expect(body.version).toBeUndefined(); // v1 without metadata: older servers refuse the field
  expect(out).toMatchObject({
    expires_at: "2026-12-05T00:00:00Z",
    burn_after_reading: true,
    password_protected: false,
    zero_knowledge: true,
    delete_token: "tok",
  });
  const url = String(out.url);
  expect(url.startsWith(`${ORIGIN}/p/AbC123xYz789#`)).toBe(true);
  const key = b64uDecode(url.split("#")[1]!);
  const sealed = {
    ciphertext: b64uDecode(body.ciphertext),
    iv: b64uDecode(body.iv),
    salt: b64uDecode(body.salt),
    flags: { burn: true, password: false },
  };
  expect(await decrypt(key, sealed)).toBe("hello agent");
});

test("create_paste encrypts a title and a language (format v2)", async () => {
  const { mc } = setup("/");
  await settle(mc, 1);
  const out = (await mc.get("create_paste").execute({ text: "-a\n+b\n", title: "fix.patch", language: "diff" })) as Record<string, unknown>;
  const body = posted[0]!;
  expect(body.version).toBe(2);
  expect(JSON.stringify(body)).not.toContain("fix.patch");
  const key = b64uDecode(String(out.url).split("#")[1]!);
  const sealed = {
    ciphertext: b64uDecode(body.ciphertext),
    iv: b64uDecode(body.iv),
    salt: b64uDecode(body.salt),
    flags: { burn: false, password: false, version: 2 },
  };
  expect(await decryptContent(key, sealed)).toEqual({ text: "-a\n+b\n", title: "fix.patch", language: "diff" });
});

test("create_paste uses the default expiration and supports a password", async () => {
  const { mc } = setup("/");
  await settle(mc, 1);
  const out = (await mc.get("create_paste").execute({ text: "x", password: "pw" })) as Record<string, unknown>;
  expect(posted[0]).toMatchObject({ expires_in: "1d", burn_after_reading: false, password: true });
  expect(out.password_protected).toBe(true);
});

test("create_paste reports invalid input in the result", async () => {
  const { mc } = setup("/");
  await settle(mc, 1);
  const t = mc.get("create_paste");
  for (const input of [{}, { text: "  " }, { text: "x", expires_in: "1y" }, { text: "x", burn_after_reading: "yes" }, { text: "x", password: 1 }, { text: "x", title: "a\nb" }, { text: "x", language: "Go" }]) {
    const out = (await t.execute(input)) as Record<string, unknown>;
    expect(typeof out.error).toBe("string");
  }
  // Too large once encrypted (random data does not compress).
  const big = Array.from({ length: 6000 }, () => String.fromCharCode(33 + Math.floor(Math.random() * 90))).join("");
  expect(((await t.execute({ text: big })) as Record<string, unknown>).error).toContain("too large");
  // Over the limit as text, even though it would compress far below it.
  expect(((await t.execute({ text: "a".repeat(5000) })) as Record<string, unknown>).error).toContain("too large");
  // Multi-byte characters count in UTF-8 bytes: 2100 × 2 bytes > 4096.
  expect(((await t.execute({ text: "é".repeat(2100) })) as Record<string, unknown>).error).toContain("too large");
  expect(posted.length).toBe(0);
});

function fakeSource(init: { state: string; burn?: boolean; text?: string; error?: string; title?: string; language?: string }, password = "") {
  const s = { burn: false, text: "", error: "", ...init };
  const calls: string[] = [];
  setPasteSource({
    snapshot: () => ({ ...s }),
    unlock: async (pw) => {
      calls.push(pw);
      if (pw === password) Object.assign(s, { state: "ready", text: "secret text" });
      return true;
    },
  });
  return calls;
}

test("read_current_paste is registered on paste pages only", async () => {
  const { mc } = setup("/p/AbC123xYz789", "#key");
  await settle(mc, 2);
  const t = mc.get("read_current_paste");
  expect(t.annotations).toEqual({ readOnlyHint: true, untrustedContentHint: true });
  const noKey = setup("/p/AbC123xYz789", "");
  await settle(noKey.mc, 1);
  expect(noKey.mc.tools[0]!.tool.name).toBe("create_paste");
});

test("read_current_paste never reveals a burn paste by itself", async () => {
  const { mc } = setup("/p/AbC123xYz789", "#key");
  await settle(mc, 2);
  const calls = fakeSource({ state: "confirm", burn: true });
  const out = (await mc.get("read_current_paste").execute({ password: "pw" })) as Record<string, unknown>;
  expect(out.status).toBe("user_action_required");
  expect(out.text).toBeUndefined();
  expect(calls).toEqual([]);
});

test("read_current_paste returns revealed text, capped", async () => {
  const { mc } = setup("/p/AbC123xYz789", "#key");
  await settle(mc, 2);
  const t = mc.get("read_current_paste");
  fakeSource({ state: "ready", burn: true, text: "hello" });
  expect(await t.execute({})).toEqual({ status: "ok", text: "hello", truncated: false, length: 5, burn_after_reading: true });
  fakeSource({ state: "ready", text: "x", title: "a.go", language: "go" });
  expect(await t.execute({})).toMatchObject({ status: "ok", text: "x", title: "a.go", language: "go" });
  fakeSource({ state: "ready", text: "a".repeat(MAX_READ_CHARS + 10) });
  const out = (await t.execute({})) as Record<string, unknown>;
  expect(out).toMatchObject({ status: "ok", truncated: true, length: MAX_READ_CHARS + 10 });
  expect(String(out.text).length).toBe(MAX_READ_CHARS);
  fakeSource({ state: "error", error: "Paste not found" });
  expect(await t.execute({})).toEqual({ status: "error", message: "Paste not found" });
  fakeSource({ state: "loading" });
  expect(((await t.execute({})) as Record<string, unknown>).status).toBe("loading");
});

test("read_current_paste handles password-protected pastes", async () => {
  const { mc } = setup("/p/AbC123xYz789", "#key");
  await settle(mc, 2);
  const t = mc.get("read_current_paste");
  let calls = fakeSource({ state: "password" }, "good");
  expect(((await t.execute({})) as Record<string, unknown>).status).toBe("password_required");
  expect(((await t.execute({ password: "bad" })) as Record<string, unknown>).status).toBe("wrong_password");
  expect(await t.execute({ password: "good" })).toMatchObject({ status: "ok", text: "secret text" });
  expect(calls).toEqual(["bad", "good"]);
});

test("tools are unregistered on pagehide and registered again from the bfcache", async () => {
  const { mc, win } = setup("/p/AbC123xYz789", "#key");
  await settle(mc, 2);
  win.dispatchEvent(new Event("pagehide"));
  expect(mc.tools.every((t) => t.signal.aborted)).toBe(true);
  const back = new Event("pageshow");
  Object.defineProperty(back, "persisted", { value: true });
  win.dispatchEvent(back);
  await settle(mc, 4);
  expect(mc.tools.slice(2).every((t) => !t.signal.aborted)).toBe(true);
  expect(configCalls).toBe(1);
});

test("a rejected registration does not break the others", async () => {
  const mc = new FakeModelContext();
  let first = true;
  const orig = mc.registerTool.bind(mc);
  mc.registerTool = (tool, opts) => {
    if (first) {
      first = false;
      return Promise.reject(new DOMException("taken", "InvalidStateError"));
    }
    return orig(tool, opts);
  };
  initWebMCP({ mc, origin: ORIGIN, pathname: "/p/AbC123xYz789", hash: "#k", win: new EventTarget() });
  await settle(mc, 1);
  expect(mc.tools[0]!.tool.name).toBe("read_current_paste");
});
