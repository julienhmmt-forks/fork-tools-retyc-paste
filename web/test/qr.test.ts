import { expect, test } from "bun:test";
import { qrPath } from "../src/ts/qr";

const URL = "https://paste.retyc.com/p/AbC123xYz789#" + "k".repeat(43);

test("QR path includes the quiet zone and starts with the finder pattern", () => {
  const { size, d } = qrPath(URL);
  // Version 5 (37 modules) at level M for an ~80-byte link, plus 4 modules each side.
  expect(size).toBe(37 + 8);
  // Top-left finder: a run of 7 dark modules right after the quiet zone.
  expect(d.startsWith("M4 4h7v1h-7z")).toBe(true);
});

test("QR path is deterministic and differs per input", () => {
  expect(qrPath(URL).d).toBe(qrPath(URL).d);
  expect(qrPath(URL).d).not.toBe(qrPath(URL + "x").d);
});
