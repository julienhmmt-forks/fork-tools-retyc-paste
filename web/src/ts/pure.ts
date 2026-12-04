// DOM-free helpers (unit-tested).

/** Max decompressed size accepted by the viewer, whatever the server says. */
export const MAX_VIEW_BYTES = 16 * 1024 * 1024;
/** Line numbers are not rendered beyond this many lines. */
export const MAX_NUMBERED_LINES = 100_000;

/** Share link built from our own origin, never from a server-supplied URL. */
export function buildShareUrl(origin: string, id: string, keyB64u: string): string {
  if (!/^[0-9A-Za-z]{1,64}$/.test(id)) throw new Error("invalid paste id");
  return `${origin}/p/${id}#${keyB64u}`;
}

/**
 * Decompression cap relative to the server's max_size (which bounds the ciphertext):
 * text compresses well, so allow 8x, within [1 MiB, MAX_VIEW_BYTES].
 */
export function plaintextLimit(maxSize: number | undefined): number {
  if (!maxSize || !Number.isFinite(maxSize) || maxSize <= 0) return MAX_VIEW_BYTES;
  return Math.min(MAX_VIEW_BYTES, Math.max(1024 * 1024, Math.floor(maxSize) * 8));
}

/** Number of displayed lines: one trailing newline does not start a new line. */
export function countLines(text: string): number {
  let n = 1;
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) n++;
  return text.endsWith("\n") ? n - 1 : n;
}

/** Line-number gutter as a single string ("1\n2\n..."), empty when too many lines. */
export function gutterText(lines: number): string {
  if (lines > MAX_NUMBERED_LINES) return "";
  const parts = new Array<number>(lines);
  for (let i = 0; i < lines; i++) parts[i] = i + 1;
  return parts.join("\n");
}
