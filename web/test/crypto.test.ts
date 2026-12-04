import { expect, test } from "bun:test";
import vectors from "../../internal/crypto/testdata/vectors.json";
import { b64uDecode, b64uEncode, decrypt, DecryptError, encrypt, newKey } from "../src/ts/crypto";

for (const v of vectors) {
  test(`decrypts vector ${v.name}`, async () => {
    const sealed = {
      ciphertext: b64uDecode(v.ciphertext),
      iv: b64uDecode(v.iv),
      salt: b64uDecode(v.salt),
      flags: { burn: v.burn_after_reading, password: v.password !== "" },
    };
    expect(await decrypt(b64uDecode(v.key), sealed, v.password)).toBe(v.plaintext);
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
    expect(sealed.flags).toEqual({ burn, password: password !== "" });
  });
}

test("base64url round-trip", () => {
  const b = crypto.getRandomValues(new Uint8Array(32));
  const s = b64uEncode(b);
  expect(s).toHaveLength(43);
  expect(b64uDecode(s)).toEqual(b);
});
