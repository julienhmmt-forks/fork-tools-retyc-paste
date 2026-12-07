import { expect, test } from "bun:test";
import { Client, encodeKey, InvalidShareURLError, newKey, parseShareURL, shareURL } from "../src/index.js";

const key = newKey();
const k = encodeKey(key);
const id = "AbC123xYz789";

test("parses a share URL", () => {
  const su = parseShareURL(`https://paste.retyc.com/p/${id}#${k}`);
  expect(su).toEqual({ base: "https://paste.retyc.com", id, key });
});

test("keeps a path prefix, a port, and ignores the query and surrounding spaces", () => {
  expect(parseShareURL(` http://localhost:8080/paste/p/${id}?x=1#${k}\n`).base).toBe("http://localhost:8080/paste");
  expect(parseShareURL(`https://paste.example.com/a/b/p/${id}#${k}`).base).toBe("https://paste.example.com/a/b");
});

for (const [name, url] of [
  ["not a URL", "nope"],
  ["ftp scheme", `ftp://paste.retyc.com/p/${id}#${k}`],
  ["no /p/", `https://paste.retyc.com/x/${id}#${k}`],
  ["short id", `https://paste.retyc.com/p/AbC123#${k}`],
  ["bad id chars", `https://paste.retyc.com/p/AbC123xYz78_#${k}`],
  ["trailing slash after id", `https://paste.retyc.com/p/${id}/#${k}`],
  ["missing fragment", `https://paste.retyc.com/p/${id}`],
  ["empty fragment", `https://paste.retyc.com/p/${id}#`],
  ["short key", `https://paste.retyc.com/p/${id}#${encodeKey(key.subarray(0, 31))}`],
  ["long key", `https://paste.retyc.com/p/${id}#${encodeKey(new Uint8Array(33))}`],
  ["non-base64url key", `https://paste.retyc.com/p/${id}#${k.slice(0, 42)}+`],
] as const) {
  test(`rejects ${name}`, () => {
    expect(() => parseShareURL(url)).toThrow(InvalidShareURLError);
  });
}

test("shareURL builds from the base", () => {
  expect(shareURL("https://paste.retyc.com/", id, key)).toBe(`https://paste.retyc.com/p/${id}#${k}`);
  expect(shareURL("https://paste.example.com/sub//", id, key)).toBe(`https://paste.example.com/sub/p/${id}#${k}`);
  expect(() => shareURL("https://paste.retyc.com", "../x", key)).toThrow();
  expect(() => shareURL("https://paste.retyc.com", id, new Uint8Array(16))).toThrow();
  expect(parseShareURL(shareURL("https://paste.retyc.com", id, key))).toEqual({ base: "https://paste.retyc.com", id, key });
});

test("base URL normalisation", () => {
  expect(new Client().baseURL).toBe("https://paste.retyc.com");
  expect(new Client("https://Paste.Retyc.com/").baseURL).toBe("https://paste.retyc.com");
  expect(new Client("https://paste.example.com/sub/?q=1#frag").baseURL).toBe("https://paste.example.com/sub");
  expect(new Client("http://127.0.0.1:8080").baseURL).toBe("http://127.0.0.1:8080");
  for (const bad of ["", "paste.retyc.com", "ftp://paste.retyc.com", "https://user:pw@paste.retyc.com"]) {
    expect(() => new Client(bad)).toThrow("invalid server URL");
  }
});

test("sameServer compares scheme, host and path prefix", () => {
  const c = new Client("https://paste.example.com/sub/");
  const su = (u: string) => parseShareURL(`${u}/p/${id}#${k}`);
  expect(c.sameServer(su("https://paste.example.com/sub"))).toBe(true);
  expect(c.sameServer(su("https://PASTE.example.com/sub"))).toBe(true);
  expect(c.sameServer(su("https://paste.example.com:443/sub"))).toBe(true);
  expect(c.sameServer(su("http://paste.example.com/sub"))).toBe(false);
  expect(c.sameServer(su("https://paste.example.com"))).toBe(false);
  expect(c.sameServer(su("https://paste.example.com/other"))).toBe(false);
  expect(c.sameServer(su("https://evil.example.com/sub"))).toBe(false);
  expect(c.sameServer(su("https://paste.example.com:8443/sub"))).toBe(false);
});

const messageOf = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    return (e as Error).message;
  }
  throw new Error("did not throw");
};

test("errors never echo the key or credentials", () => {
  expect(messageOf(() => parseShareURL(`paste.retyc.com/p/AbC123xYz789#${k}`))).not.toContain(k);
  // A # percent-encoded by a chat or mail client puts the key in the path.
  expect(messageOf(() => parseShareURL(`https://paste.retyc.com/p/AbC123xYz789%23${k}`))).not.toContain(k);
  expect(messageOf(() => new Client("https://user:hunter2@paste.retyc.com"))).not.toContain("hunter2");
});
