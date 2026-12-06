import { expect, test } from "bun:test";
import { buildShareUrl, countLines, gutterText, MAX_NUMBERED_LINES, MAX_VIEW_BYTES, parsePresets, plaintextLimit } from "../src/ts/pure";

test("share URL uses the given origin", () => {
  expect(buildShareUrl("https://p.example", "AbC123xYz789", "KEY")).toBe("https://p.example/p/AbC123xYz789#KEY");
  expect(() => buildShareUrl("https://p.example", "../evil", "K")).toThrow();
  expect(() => buildShareUrl("https://p.example", "a/b", "K")).toThrow();
});

test("plaintext limit follows max_size within bounds", () => {
  expect(plaintextLimit(undefined)).toBe(MAX_VIEW_BYTES);
  expect(plaintextLimit(NaN)).toBe(MAX_VIEW_BYTES);
  expect(plaintextLimit(1024)).toBe(1024 * 1024);
  expect(plaintextLimit(1048576)).toBe(8 * 1048576);
  expect(plaintextLimit(10 * 1048576)).toBe(MAX_VIEW_BYTES);
});

test("countLines ignores a single trailing newline", () => {
  expect(countLines("")).toBe(1);
  expect(countLines("a")).toBe(1);
  expect(countLines("a\n")).toBe(1);
  expect(countLines("a\nb")).toBe(2);
  expect(countLines("a\nb\n")).toBe(2);
  expect(countLines("a\n\n")).toBe(2);
  expect(countLines("\n")).toBe(1);
});

test("gutter is one string, capped", () => {
  expect(gutterText(3)).toBe("1\n2\n3");
  expect(gutterText(MAX_NUMBERED_LINES + 1)).toBe("");
  const t0 = performance.now();
  const big = "x\n".repeat(50_000);
  expect(countLines(big)).toBe(50_000);
  expect(gutterText(50_000).length).toBeGreaterThan(0);
  expect(performance.now() - t0).toBeLessThan(200);
});

test("presets keep valid values and drop the rest", () => {
  const allowed = ["5m", "1h", "1d"];
  expect(parsePresets("?expires=1h&burn=1&password=true", allowed)).toEqual({ expires: "1h", burn: true, password: true });
  expect(parsePresets("?burn=FALSE&password=0", allowed)).toEqual({ burn: false, password: false });
  expect(parsePresets("", allowed)).toEqual({});
  expect(parsePresets("?expires=never&burn=yes&foo=bar", allowed)).toEqual({});
  expect(parsePresets("?expires=1H", allowed)).toEqual({});
  expect(parsePresets("?expires=toString&burn=constructor", allowed)).toEqual({});
});

test("a password value in the URL is never used", () => {
  expect(parsePresets("?password=hunter2", [])).toEqual({ passwordIgnored: true });
  expect(parsePresets("?password=", [])).toEqual({});
});
