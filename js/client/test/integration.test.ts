// Against a real server, only when RETYC_PASTE_TEST_SERVER is set, e.g.
// RETYC_PASTE_TEST_SERVER=http://127.0.0.1:8080 bun test
import { describe, expect, test } from "bun:test";
import { Client, DecryptError, isNotFound, PasswordRequiredError, TooLargeError } from "../src/index.js";

const server = process.env.RETYC_PASTE_TEST_SERVER;

describe.skipIf(!server)("integration", () => {
  const client = new Client(server, { userAgent: "retyc-paste-js-client-test" });

  test("config", async () => {
    const cfg = await client.config();
    expect(cfg.maxSize).toBeGreaterThan(0);
    expect(cfg.expirations).toContain(cfg.defaultExpiration);
  });

  test("create, meta, get, delete (v2)", async () => {
    const c = await client.create("hello from the JS client\n", { title: "hello.txt", language: "plaintext" });
    expect(c.url.startsWith(`${client.baseURL}/p/${c.id}#`)).toBe(true);
    const m = await client.meta(c.id);
    expect(m).toMatchObject({ id: c.id, version: 2, password: false, burnAfterReading: false });
    const p = await client.get(c.url);
    expect(p).toMatchObject({ id: c.id, text: "hello from the JS client\n", title: "hello.txt", language: "plaintext" });
    await client.delete(c.id, c.deleteToken);
    expect(isNotFound(await client.meta(c.id).catch((e: unknown) => e))).toBe(true);
  });

  test("password + burn after reading", async () => {
    const c = await client.create("burn me", { password: "pw", burnAfterReading: true });
    await expect(client.get(c.url)).rejects.toBeInstanceOf(PasswordRequiredError);
    // Not consumed by the refused attempt.
    expect((await client.meta(c.id)).burnAfterReading).toBe(true);
    expect((await client.get(c.url, { password: "pw" })).text).toBe("burn me");
    expect(isNotFound(await client.get(c.url, { password: "pw" }).catch((e: unknown) => e))).toBe(true);
  });

  test("wrong password destroys a burn paste", async () => {
    const c = await client.create("burn me", { password: "pw", burnAfterReading: true });
    const err = await client.get(c.url, { password: "nope" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DecryptError);
    expect(isNotFound(await client.meta(c.id).catch((e: unknown) => e))).toBe(true);
  });

  test("max_size is enforced client-side", async () => {
    const { maxSize } = await client.config();
    await expect(client.create("x".repeat(maxSize + 1))).rejects.toBeInstanceOf(TooLargeError);
  });
});
