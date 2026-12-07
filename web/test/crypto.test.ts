import { expect, test } from "bun:test";
import vectors from "../../internal/crypto/testdata/vectors.json";
import { b64uDecode, b64uEncode, type Content, decrypt, decryptContent, DecryptError, encrypt, newKey, validLanguage, validTitle } from "../src/ts/crypto";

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
    expect(await decryptContent(b64uDecode(v.key), sealed, v.password)).toEqual(want);
    // The version is bound by the AAD.
    const flipped = { ...sealed, flags: { ...sealed.flags, version: 3 - sealed.flags.version } };
    await expect(decrypt(b64uDecode(v.key), flipped, v.password)).rejects.toBeInstanceOf(DecryptError);
  });
}

test("vector fails with wrong password or flipped flags", async () => {
  const v = vectors.find((x) => x.password !== "")!;
  const base = { ciphertext: b64uDecode(v.ciphertext), iv: b64uDecode(v.iv), salt: b64uDecode(v.salt) };
  const key = b64uDecode(v.key);
  const flags = { burn: v.burn_after_reading, password: true };
  await expect(decrypt(key, { ...base, flags }, "nope")).rejects.toBeInstanceOf(DecryptError);
  await expect(decrypt(key, { ...base, flags: { ...flags, burn: !flags.burn } }, v.password)).rejects.toBeInstanceOf(DecryptError);
});

for (const [password, burn] of [["", false], ["", true], ["héllo wörld", false], ["pw", true]] as const) {
  test(`round-trip password=${password !== ""} burn=${burn}`, async () => {
    const key = newKey();
    const text = "line1\nünïcödé ✓ 🔥\n" + "x".repeat(100_000);
    const sealed = await encrypt(key, text, { password, burn });
    expect(await decrypt(key, sealed, password)).toBe(text);
    expect(sealed.flags).toEqual({ burn, password: password !== "", version: 1 });
  });
}

test("v2 round-trip with title and language", async () => {
  const key = newKey();
  const sealed = await encrypt(key, "x <b>\n", { title: "main.go", language: "go", password: "pw" });
  expect(sealed.flags.version).toBe(2);
  expect(await decryptContent(key, sealed, "pw")).toEqual({ text: "x <b>\n", title: "main.go", language: "go" });
  expect(await decrypt(key, sealed, "pw")).toBe("x <b>\n");
});

test("rejects invalid metadata", async () => {
  const key = newKey();
  await expect(encrypt(key, "x", { title: "a\nb" })).rejects.toThrow();
  await expect(encrypt(key, "x", { language: "Go" })).rejects.toThrow();
  expect(validTitle("é".repeat(128))).toBe(true);
  expect(validTitle("é".repeat(129))).toBe(false);
  expect(validTitle("report\u202etxt.exe")).toBe(false);
  expect(validTitle("a\u2068b")).toBe(false);
  expect(validTitle("👩\u200d💻 notes.md")).toBe(true);
  expect(validLanguage("c++")).toBe(true);
  expect(validLanguage("")).toBe(false);
});

test("a leading BOM is kept, like Go (v1 and v2)", async () => {
  const key = newKey();
  for (const opts of [{}, { title: "a.txt" }]) {
    const c = await decryptContent(key, await encrypt(key, "\ufeffhello", opts));
    expect(c.text).toBe("\ufeffhello");
  }
});
