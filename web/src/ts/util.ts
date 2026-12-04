import { ApiError } from "./api";

export const MSG_GENERIC = "Something went wrong.";
export const MSG_NOT_FOUND = "Paste not found, expired or already burned.";
export const MSG_NO_CRYPTO =
  "Your browser does not support the required encryption features (WebCrypto / CompressionStream).";

export async function copyText(s: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(s);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = s;
    ta.setAttribute("readonly", "");
    ta.className = "fixed -top-96 opacity-0";
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}

export function fmtRemaining(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  return `${s}s`;
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 429) return e.retryAfter ? `Too many requests. Try again in ${e.retryAfter} seconds.` : "Too many requests. Try again in a moment.";
    if (e.status === 404) return MSG_NOT_FOUND;
    if (e.status === 0) return "Network error. Check your connection and try again.";
    return e.message || MSG_GENERIC;
  }
  return e instanceof Error && e.message ? e.message : MSG_GENERIC;
}

export const hasCrypto = () =>
  typeof crypto !== "undefined" && !!crypto.subtle && typeof CompressionStream !== "undefined";
