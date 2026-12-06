import { ApiError, getConfig, getMeta, getPaste, type PasteDoc } from "./api";
import { b64uDecode, decryptContent, DecryptError, supportedVersion, type Bytes, type Content, type Sealed } from "./crypto";
import type { Token } from "marked";
import { CLONE_KEY } from "./create";
import { downloadName, findLanguage, languageFromTitle, PLAINTEXT } from "./languages";
import { countLines, gutterText, MAX_VIEW_BYTES, plaintextLimit } from "./pure";
import { openQRDialog } from "./qr";
import { copyText, errorMessage, fmtRemaining, hasCrypto, MSG_GENERIC, MSG_NO_CRYPTO, MSG_NOT_FOUND } from "./util";
import { setPasteSource } from "./webmcp";

const MSG_BAD_KEY = "The decryption key in this link is invalid or the paste was altered.";
const MSG_PREVIEW_FAILED = "This Markdown could not be previewed in time: showing its source.";

/** Markdown larger than this is shown as source only. */
const MAX_PREVIEW_CHARS = 512 * 1024;
/** marked is quadratic on some inputs: past this delay its worker is stopped. */
const PREVIEW_DEADLINE_MS = 3000;

/** marked's tokens for a text, lexed in md-worker.ts; rejects past the deadline. */
function lexMarkdown(src: string, workerURL: string | undefined): Promise<Token[]> {
  if (!workerURL) return Promise.reject(new Error("no Markdown worker"));
  return new Promise((resolve, reject) => {
    const w = new Worker(workerURL, { type: "module" });
    const finish = (settle: () => void) => {
      clearTimeout(timer);
      w.terminate();
      settle();
    };
    const timer = setTimeout(() => finish(() => reject(new Error("Markdown preview timed out"))), PREVIEW_DEADLINE_MS);
    w.onmessage = (e: MessageEvent<{ tokens?: Token[] }>) =>
      finish(() => (Array.isArray(e.data?.tokens) ? resolve(e.data.tokens) : reject(new Error("Markdown lexing failed"))));
    w.onerror = () => finish(() => reject(new Error("Markdown worker failed")));
    w.postMessage(src);
  });
}

type State = "loading" | "error" | "confirm" | "password" | "ready";

export default () => {
  // Kept outside the reactive state: Alpine proxies break typed arrays.
  let doc: PasteDoc | null = null;
  let key: Bytes | null = null;
  let timer = 0;
  let id = "";
  let limit = MAX_VIEW_BYTES;
  let mdRendered = false;
  return {
  state: "loading" as State,
  error: "",
  errorKind: "error",
  password: "",
  pwError: "",
  busy: false,
  // Long lines wrap by default on phones (below Tailwind's sm breakpoint) instead of scrolling sideways.
  wrap: matchMedia("(max-width: 639px)").matches,
  raw: false,
  burned: false,
  text: "",
  title: "",
  /** Language stored in the paste (format v2), "" when none. */
  language: "",
  /** Language actually used for highlighting, "" while plain. */
  hlLanguage: "",
  hlDetected: false,
  /** Highlighting on (the reader can switch to plain text, line numbers kept). */
  colors: true,
  isMarkdown: false,
  /** Markdown shown rendered rather than as source. */
  preview: false,
  /** Why the preview is not shown ("" when it is, or was never asked for). */
  previewNote: "",
  lineCount: 0,
  remaining: "",
  created: "",
  createdISO: "",
  copied: false,
  linkCopied: false,

  async init() {
    // WebMCP read_current_paste reads through this bridge (it never calls load(): no silent burn).
    setPasteSource({
      snapshot: () => ({
        state: this.state, burn: this.burned, text: this.text, error: this.error, title: this.title, language: this.language,
      }),
      unlock: async (password: string) => {
        if (this.busy) return false;
        this.pwError = "";
        await this.open(password);
        return true;
      },
    });
    const m = location.pathname.match(/^\/p\/([0-9A-Za-z]+)\/?$/);
    const hash = location.hash.slice(1);
    if (!m) return this.fail(MSG_NOT_FOUND, "notfound");
    if (!hash) return this.fail("This link is incomplete: the decryption key (the part after #) is missing.", "nokey");
    if (!hasCrypto()) return this.fail(MSG_NO_CRYPTO);
    try {
      key = b64uDecode(hash);
      if (key.length !== 32) throw new Error();
    } catch {
      return this.fail(MSG_BAD_KEY, "nokey");
    }
    id = m[1]!;
    // Ask for the metadata first: it never consumes the paste, so link scanners and
    // previews (which do not run this script) cannot burn it, and neither can a mere page load.
    try {
      const [meta, cfg] = await Promise.all([getMeta(id), getConfig().catch(() => null)]);
      if (!supportedVersion(meta.version) || meta.id !== id) throw new Error(MSG_GENERIC);
      limit = plaintextLimit(cfg?.max_size);
      this.burned = meta.burn_after_reading;
    } catch (e) {
      return this.fail(errorMessage(e), e instanceof ApiError && e.status === 404 ? "notfound" : "error");
    }
    if (this.burned) {
      this.state = "confirm";
      return;
    }
    await this.load();
  },

  /** Fetches the paste. For burn-after-reading pastes this destroys it on the server. */
  async load() {
    if (this.busy) return;
    this.busy = true;
    this.state = "loading";
    try {
      // Keep the data in memory: a burned paste cannot be fetched again.
      doc = await getPaste(id);
      if (!supportedVersion(doc.version) || doc.id !== id) throw new Error(MSG_GENERIC);
    } catch (e) {
      this.busy = false;
      return this.fail(errorMessage(e), e instanceof ApiError && e.status === 404 ? "notfound" : "error");
    }
    this.busy = false;
    this.burned = doc.burn_after_reading;
    if (doc.password) {
      this.state = "password";
      setTimeout(() => document.getElementById("pw")?.focus(), 0);
    } else {
      await this.open("");
    }
  },

  reveal() {
    void this.load();
  },

  fail(msg: string, kind = "error") {
    this.error = msg;
    this.errorKind = kind;
    this.state = "error";
  },

  async open(password: string) {
    const d = doc;
    if (!d || !key) return;
    const sealed: Sealed = {
      ciphertext: b64uDecode(d.ciphertext),
      iv: b64uDecode(d.iv),
      salt: b64uDecode(d.salt),
      flags: { burn: d.burn_after_reading, password: d.password, version: d.version },
    };
    this.busy = true;
    try {
      this.show(await decryptContent(key, sealed, password, limit));
    } catch (e) {
      if (e instanceof DecryptError && d.password) {
        this.pwError = "Wrong password.";
        this.state = "password";
      } else {
        this.fail(e instanceof DecryptError ? MSG_BAD_KEY : errorMessage(e), "nokey");
      }
    } finally {
      this.busy = false;
    }
  },

  unlock() {
    if (this.busy || !this.password) return;
    this.pwError = "";
    void this.open(this.password);
  },

  show(c: Content) {
    const text = c.text;
    this.text = text;
    this.title = c.title ?? "";
    this.language = c.language ?? "";
    // Paste language, else the one implied by the title, else detection (undefined).
    const lang = this.language || languageFromTitle(this.title)?.id;
    this.isMarkdown = findLanguage(lang)?.id === "markdown" && text.length <= MAX_PREVIEW_CHARS;
    this.preview = this.isMarkdown;
    if (this.title) document.title = `${this.title} — retyc-paste`;
    this.password = "";
    this.state = "ready";
    this.lineCount = countLines(text);
    this.createdISO = doc?.created_at ?? "";
    this.created = doc ? new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" }).format(new Date(doc.created_at)) : "";
    // Safe rendering: two text nodes (content + line-number gutter), never HTML and never
    // one DOM node per line, so huge pastes stay cheap.
    const lc = this.lineCount;
    queueMicrotask(() => {
      const content = document.getElementById("code-content");
      const gutter = document.getElementById("code-gutter");
      if (content) content.textContent = text;
      if (gutter) gutter.textContent = gutterText(lc);
      if (this.preview) void this.renderPreview();
      void this.colorize(lang);
    });
    this.tick();
    timer = window.setInterval(() => this.tick(), 1000);
  },

  /** Highlights in the background; the plain text stays shown until it is done. */
  async colorize(lang: string | undefined) {
    const el = document.getElementById("code-hl");
    if (!el) return;
    try {
      const { highlight, renderTree } = await import("./highlight");
      const r = await highlight(this.text, lang);
      if (!r.tree || !r.language) return;
      el.replaceChildren(renderTree(r.tree));
      this.hlLanguage = r.language;
      this.hlDetected = r.detected;
    } catch {
      // Highlighting is cosmetic: on any failure (e.g. a chunk that cannot load) the text stays plain.
    }
  },

  async renderPreview() {
    if (mdRendered) return;
    mdRendered = true;
    const el = document.getElementById("md-preview");
    if (!el) return;
    this.previewNote = "";
    try {
      const [tokens, { renderMarkdown }, { highlight, renderTree }] = await Promise.all([
        lexMarkdown(this.text, el.dataset.worker),
        import("./markdown"),
        import("./highlight"),
      ]);
      el.replaceChildren(
        renderMarkdown(tokens, document, (code, src, lang) => {
          void highlight(src, findLanguage(lang)?.id ?? PLAINTEXT).then((r) => r.tree && code.replaceChildren(renderTree(r.tree)));
        }),
      );
    } catch {
      mdRendered = false;
      this.preview = false;
      this.previewNote = MSG_PREVIEW_FAILED;
    }
  },

  tick() {
    const exp = doc?.expires_at;
    if (!exp) {
      this.remaining = "Never expires";
      clearInterval(timer);
      return;
    }
    const ms = new Date(exp).getTime() - Date.now();
    this.remaining = ms <= 0 ? "Expired" : `Expires in ${fmtRemaining(ms)}`;
  },

  get isLoading() {
    return this.state === "loading";
  },
  get isError() {
    return this.state === "error";
  },
  get isConfirm() {
    return this.state === "confirm";
  },
  get isPassword() {
    return this.state === "password";
  },
  get isReady() {
    return this.state === "ready";
  },
  get hasPwError() {
    return this.pwError !== "";
  },
  get codeClass(): string {
    return "code" + (this.wrap ? " wrap" : "") + (this.raw ? " raw" : "");
  },
  get hasTitle(): boolean {
    return this.title !== "";
  },
  get heading(): string {
    return this.title || "Encrypted paste";
  },
  get headingClass(): string {
    return this.title ? "mb-3 break-all font-mono text-lg font-medium text-highlighted" : "sr-only";
  },
  get canColor(): boolean {
    return this.hlLanguage !== "";
  },
  get showColored(): boolean {
    return this.colors && this.hlLanguage !== "";
  },
  get showPlain(): boolean {
    return !this.showColored;
  },
  get hasPreviewNote(): boolean {
    return this.previewNote !== "";
  },
  get showCode(): boolean {
    return !this.preview;
  },
  get colorsPressed(): string {
    return String(this.colors);
  },
  get previewPressed(): string {
    return String(this.preview);
  },
  get languageLabel(): string {
    const l = findLanguage(this.hlLanguage);
    if (!l) return "";
    return this.hlDetected ? `${l.label} (detected)` : l.label;
  },
  toggleColors() {
    this.colors = !this.colors;
  },
  togglePreview() {
    this.preview = !this.preview;
    if (this.preview) void this.renderPreview();
  },
  get linesLabel(): string {
    return `${this.lineCount} ${this.lineCount === 1 ? "line" : "lines"}`;
  },
  get copyLabel(): string {
    return this.copied ? "Copied" : "Copy text";
  },
  get errorIsNotFound(): boolean {
    return this.errorKind === "notfound";
  },
  get wrapPressed(): string {
    return String(this.wrap);
  },
  get rawPressed(): string {
    return String(this.raw);
  },
  toggleWrap() {
    this.wrap = !this.wrap;
  },
  toggleRaw() {
    this.raw = !this.raw;
  },
  async copy() {
    if (await copyText(this.text)) {
      this.copied = true;
      setTimeout(() => (this.copied = false), 1800);
    }
  },
  async copyLink(e?: Event) {
    e?.preventDefault();
    if (await copyText(location.href)) {
      this.linkCopied = true;
      setTimeout(() => (this.linkCopied = false), 1800);
    }
  },
  showQr() {
    if (!this.burned) openQRDialog(location.href, "QR code of this paste's link");
  },
  download() {
    const url = URL.createObjectURL(new Blob([this.text], { type: "text/plain;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = downloadName(this.title, doc?.id ?? "");
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  clone() {
    try {
      sessionStorage.setItem(CLONE_KEY, JSON.stringify({ text: this.text, title: this.title, language: this.language }));
    } catch {}
    location.href = "/";
  },
  };
};
