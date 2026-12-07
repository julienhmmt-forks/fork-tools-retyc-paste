import { expect, test } from "bun:test";
import vectors from "../../../internal/crypto/testdata/vectors.json";
import {
  b64uDecode,
  b64uEncode,
  type Content,
  CorruptError,
  decodeKey,
  decrypt,
  decryptContent,
  DecryptError,
  encodeKey,
  encrypt,
  newKey,
  PasswordRequiredError,
  validLanguage,
  validTitle,
} from "../src/index.js";

const te = new TextEncoder();

for (const v of vectors) {
  test(`decrypts vector ${v.name}`, async () => {
    const sealed = {
      ciphertext: b64uDecode(v.ciphertext),
      iv: b64uDecode(v.iv),
      salt: b64uDecode(v.salt),
      flags: { burn: v.burn_after_reading, password: v.password !== "", version: v.version ?? 1 },
    };
    const want: Content = { text: v.plaintext };
    if (v.title) want.title = v.title;
    if (v.language) want.language = v.language;
    const key = decodeKey(v.key);
    expect(await decryptContent(key, sealed, v.password)).toEqual(want);
    // The version is bound by the AAD.
    const flipped = { ...sealed, flags: { ...sealed.flags, version: 3 - sealed.flags.version } };
    await expect(decrypt(key, flipped, v.password)).rejects.toBeInstanceOf(DecryptError);
    // So are the burn and password flags.
    const burnFlipped = { ...sealed, flags: { ...sealed.flags, burn: !sealed.flags.burn } };
    await expect(decrypt(key, burnFlipped, v.password)).rejects.toBeInstanceOf(DecryptError);
  });
}

test("vector fails with a wrong password, a missing one or a wrong key", async () => {
  const v = vectors.find((x) => x.password !== "")!;
  const sealed = {
    ciphertext: b64uDecode(v.ciphertext),
    iv: b64uDecode(v.iv),
    salt: b64uDecode(v.salt),
    flags: { burn: v.burn_after_reading, password: true, version: v.version ?? 1 },
  };
  const key = b64uDecode(v.key);
  await expect(decrypt(key, sealed, "nope")).rejects.toBeInstanceOf(DecryptError);
  await expect(decrypt(key, sealed, "")).rejects.toBeInstanceOf(PasswordRequiredError);
  await expect(decrypt(key, { ...sealed, flags: { ...sealed.flags, password: false } }, v.password)).rejects.toBeInstanceOf(
    DecryptError,
  );
  await expect(decrypt(newKey(), sealed, v.password)).rejects.toBeInstanceOf(DecryptError);
});

test("unsupported version is refused", async () => {
  const key = newKey();
  const sealed = await encrypt(key, "x");
  await expect(decrypt(key, { ...sealed, flags: { ...sealed.flags, version: 3 } })).rejects.toThrow("unsupported paste version 3");
});

for (const [password, burn] of [["", false], ["", true], ["héllo wörld", false], ["pw", true]] as const) {
  test(`v1 round-trip password=${password !== ""} burn=${burn}`, async () => {
    const key = newKey();
    const text = "line1\nünïcödé ✓ 🔥\n" + "x".repeat(100_000);
    const sealed = await encrypt(key, text, { password, burn });
    expect(sealed.flags).toEqual({ burn, password: password !== "", version: 1 });
    expect(sealed.iv.length).toBe(12);
    expect(sealed.salt.length).toBe(16);
    expect(await decrypt(key, sealed, password)).toBe(text);
  });
}

test("v2 round-trip with title and language", async () => {
  const key = newKey();
  const sealed = await encrypt(key, "x <b>\n", { title: "main.go", language: "go", password: "pw", burn: true });
  expect(sealed.flags).toEqual({ burn: true, password: true, version: 2 });
  expect(await decryptContent(key, sealed, "pw")).toEqual({ text: "x <b>\n", title: "main.go", language: "go" });
  expect(await decrypt(key, sealed, "pw")).toBe("x <b>\n");
  const titleOnly = await encrypt(key, "y", { title: "notes.md" });
  expect(await decryptContent(key, titleOnly)).toEqual({ text: "y", title: "notes.md" });
});

test("empty text round-trips", async () => {
  const key = newKey();
  expect(await decrypt(key, await encrypt(key, ""))).toBe("");
});

test("decompression limit", async () => {
  const key = newKey();
  const sealed = await encrypt(key, "a".repeat(1 << 20));
  await expect(decrypt(key, sealed, "", 1000)).rejects.toThrow("plaintext too large");
  expect((await decrypt(key, sealed, "", 1 << 20)).length).toBe(1 << 20);
});

test("malformed v2 plaintexts", async () => {
  const key = newKey();
  const bad = await encryptRaw(key, te.encode('["array"]\ntext'));
  await expect(decryptContent(key, bad)).rejects.toBeInstanceOf(CorruptError);
  const noNewline = await encryptRaw(key, te.encode('{"title":"x"}'));
  await expect(decryptContent(key, noNewline)).rejects.toBeInstanceOf(CorruptError);
  const ignored = await encryptRaw(key, te.encode('{"title":"a\\u202eb","language":"Go","other":1}\ntext'));
  expect(await decryptContent(key, ignored)).toEqual({ text: "text" });
});

test("rejects invalid metadata", async () => {
  const key = newKey();
  await expect(encrypt(key, "x", { title: "a\nb" })).rejects.toThrow();
  await expect(encrypt(key, "x", { language: "Go" })).rejects.toThrow();
  expect(validTitle("é".repeat(128))).toBe(true);
  expect(validTitle("é".repeat(129))).toBe(false);
  expect(validTitle("report\u202etxt.exe")).toBe(false);
  expect(validTitle("a\u2068b")).toBe(false);
  expect(validTitle("👩‍💻 notes.md")).toBe(true);
  expect(validLanguage("c++")).toBe(true);
  expect(validLanguage("")).toBe(false);
});

test("base64url and key codec", () => {
  const b = new Uint8Array([0xfb, 0xff, 0xfe, 0x00, 0x01]);
  expect(b64uEncode(b)).toBe("-__-AAE");
  expect(b64uDecode("-__-AAE")).toEqual(b);
  expect(() => b64uDecode("abc=")).toThrow();
  expect(() => b64uDecode("a+b/")).toThrow();
  const key = newKey();
  expect(encodeKey(key)).toHaveLength(43);
  expect(decodeKey(encodeKey(key))).toEqual(key);
  expect(() => decodeKey(encodeKey(key.subarray(0, 31)))).toThrow("invalid key");
});

/** Encrypts an arbitrary v2 plaintext, bypassing the header encoder (tests only). */
async function encryptRaw(key: Uint8Array, plain: Uint8Array) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const flags = { burn: false, password: false, version: 2 };
  const hk = await crypto.subtle.importKey("raw", new Uint8Array(key), "HKDF", false, ["deriveKey"]);
  const ek = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: te.encode("retyc-paste/v1/enc") },
    hk,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const packed = new Uint8Array(await new Response(new Blob([new Uint8Array(plain)]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode("retyc-paste:v2:0:0") }, ek, packed),
  );
  return { ciphertext, iv, salt, flags };
}

test("a leading BOM is kept, like Go (v1 and v2)", async () => {
  const key = newKey();
  for (const opts of [{}, { title: "a.txt" }]) {
    const c = await decryptContent(key, await encrypt(key, "\ufeffhello", opts));
    expect(c.text).toBe("\ufeffhello");
  }
});
