import { deletePaste, getConfig } from "./api";
import { DEFAULT_CONFIG, expirationChoices, publish, type Published } from "./publish";
import { parsePresets } from "./pure";
import { openQRDialog } from "./qr";
import { copyText, errorMessage, fmtBytes, hasCrypto, MSG_NO_CRYPTO } from "./util";

export const CLONE_KEY = "retyc-paste:clone";
const encoder = new TextEncoder();

const EXPIRATION_LABELS: Record<string, string> = {
  "5m": "5 minutes",
  "1h": "1 hour",
  "1d": "1 day",
  "1w": "1 week",
  "1mo": "1 month",
  never: "Never",
};

const countLines = (s: string) => (s ? s.split("\n").length : 1);

export default () => ({
  text: "",
  password: "",
  showPw: false,
  burn: false,
  burnPreset: false,
  pwRequired: false,
  expiration: "1d",
  expirations: [] as { value: string; label: string }[],
  maxSize: DEFAULT_CONFIG.max_size,
  lines: 1,
  bytes: 0,
  gutter: "1",
  busy: false,
  error: "",
  warn: "",
  result: null as Published | null,
  copied: false,
  tokenCopied: false,
  deleted: false,

  async init() {
    // Plaintext handed over by "new paste from this" must not outlive this page.
    window.addEventListener("pagehide", () => {
      try {
        sessionStorage.removeItem(CLONE_KEY);
      } catch {}
    });
    try {
      const clone = sessionStorage.getItem(CLONE_KEY);
      if (clone !== null) {
        sessionStorage.removeItem(CLONE_KEY);
        this.text = clone;
        this.count(clone);
      }
    } catch {}
    if (!hasCrypto()) this.error = MSG_NO_CRYPTO;
    let cfg = DEFAULT_CONFIG;
    try {
      cfg = await getConfig();
    } catch {
      this.warn = "Could not load server settings, using defaults.";
    }
    this.maxSize = cfg.max_size;
    const { list, def } = expirationChoices(cfg);
    this.expirations = list.map((value) => ({ value, label: EXPIRATION_LABELS[value] ?? value }));
    this.expiration = def;
    this.applyPresets(list);
    document.getElementById("editor")?.focus();
  },

  /** Options preset by the link (`?expires=1h&burn=1&password=1`); invalid values are ignored. */
  applyPresets(allowed: string[]) {
    const p = parsePresets(location.search, allowed);
    if (p.expires) this.expiration = p.expires;
    this.burnPreset = this.burn = p.burn ?? false;
    this.pwRequired = p.password ?? false;
    if (p.passwordIgnored) {
      this.warn = "The password in this link was ignored: never put a password in a URL.";
      // At least drop it from this history entry.
      const url = new URL(location.href);
      url.searchParams.delete("password");
      history.replaceState(history.state, "", url);
    }
  },

  count(v: string) {
    const lines = countLines(v);
    if (lines !== this.lines || !this.gutter) {
      this.gutter = Array.from({ length: lines }, (_, i) => i + 1).join("\n");
    }
    this.lines = lines;
    this.bytes = encoder.encode(v).length;
  },
  onInput(e: Event) {
    this.error = "";
    this.count((e.target as HTMLTextAreaElement).value);
  },
  onScroll(e: Event) {
    const g = document.getElementById("gutter");
    if (g) g.scrollTop = (e.target as HTMLTextAreaElement).scrollTop;
  },
  onTab(e: KeyboardEvent) {
    if (e.shiftKey || e.ctrlKey || e.altKey || e.metaKey) return;
    e.preventDefault();
    const ta = e.target as HTMLTextAreaElement;
    if (!document.execCommand("insertText", false, "\t")) {
      ta.setRangeText("\t", ta.selectionStart, ta.selectionEnd, "end");
      ta.dispatchEvent(new Event("input", { bubbles: true }));
    }
  },

  get stats(): string {
    return `${this.lines} ${this.lines === 1 ? "line" : "lines"} · ${fmtBytes(this.bytes)} / ${fmtBytes(this.maxSize)}`;
  },
  get over(): boolean {
    return this.bytes > this.maxSize;
  },
  get meterClass(): string {
    return this.over ? "meter over" : "meter";
  },
  get meterStyle(): Record<string, string> {
    return { width: Math.min(100, (this.bytes / this.maxSize) * 100) + "%" };
  },
  get canCreate(): boolean {
    return !this.busy && this.text.trim() !== "";
  },
  get shareHint(): string {
    return [
      this.burn ? "Burn after reading: the first person who opens the link will delete it." : "",
      this.password ? "This paste is password protected. Share the password through another channel." : "",
    ].filter(Boolean).join(" ");
  },
  get burnLabel(): string {
    return this.burn ? "true" : "false";
  },
  get createLabel(): string {
    return this.busy ? "Encrypting…" : "Create paste";
  },
  get copyLabel(): string {
    return this.copied ? "Copied" : "Copy";
  },
  togglePw() {
    this.showPw = !this.showPw;
  },
  toggleBurn() {
    this.burn = !this.burn;
  },
  selectAll(e: Event) {
    (e.target as HTMLInputElement).select();
  },
  get pwLabel(): string {
    return this.pwRequired ? "Password (required)" : "Password (optional)";
  },
  get pwPlaceholder(): string {
    return this.pwRequired ? "Required by this link" : "Extra protection";
  },
  get pwRequiredLabel(): string {
    return String(this.pwRequired);
  },
  get pwPressed(): string {
    return String(this.showPw);
  },
  get pwType(): string {
    return this.showPw ? "text" : "password";
  },

  async create() {
    if (this.result || this.busy) return;
    if (!this.text.trim()) {
      this.error = "Write something first.";
      return;
    }
    if (this.pwRequired && !this.password) {
      this.error = "This link asks for a password: set one first.";
      document.getElementById("pw")?.focus();
      return;
    }
    this.busy = true;
    this.error = "";
    try {
      this.result = await publish(location.origin, this.text, {
        password: this.password,
        burn: this.burn,
        expiresIn: this.expiration,
        maxSize: this.maxSize,
      });
      this.text = "";
      this.password = "";
      this.deleted = false;
    } catch (e) {
      this.error = errorMessage(e);
    } finally {
      this.busy = false;
    }
  },

  async copyLink() {
    if (!this.result) return;
    if (await copyText(this.result.url)) {
      this.copied = true;
      setTimeout(() => (this.copied = false), 1800);
    }
  },
  async copyToken() {
    if (!this.result) return;
    if (await copyText(this.result.token)) {
      this.tokenCopied = true;
      setTimeout(() => (this.tokenCopied = false), 1800);
    }
  },
  async remove() {
    if (!this.result) return;
    try {
      await deletePaste(this.result.id, this.result.token);
      this.deleted = true;
    } catch (e) {
      this.error = errorMessage(e);
    }
  },
  showQr() {
    if (this.result && !this.deleted) openQRDialog(this.result.url, "QR code of the share link");
  },
  reset() {
    this.result = null;
    this.error = "";
    this.count("");
    this.burn = this.burnPreset;
    setTimeout(() => document.getElementById("editor")?.focus(), 0);
  },
  get resultUrl(): string {
    return this.result?.url ?? "";
  },
  get resultToken(): string {
    return this.result?.token ?? "";
  },
  get resultHref(): string {
    return this.result?.url ?? "#";
  },
  get hasResult(): boolean {
    return this.result !== null;
  },
  get noResult(): boolean {
    return this.result === null;
  },
  get canDelete(): boolean {
    return !this.deleted;
  },
  onShortcut(e: KeyboardEvent) {
    e.preventDefault();
    void this.create();
  },
  onCopyShortcut(e: KeyboardEvent) {
    if (!this.result) return;
    e.preventDefault();
    void this.copyLink();
  },
});
