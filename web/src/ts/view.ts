import { ApiError, getConfig, getMeta, getPaste, type PasteDoc } from "./api";
import { b64uDecode, decrypt, DecryptError, type Bytes, type Sealed } from "./crypto";
import { CLONE_KEY } from "./create";
import { countLines, gutterText, MAX_VIEW_BYTES, plaintextLimit } from "./pure";
import { openQRDialog } from "./qr";
import { copyText, errorMessage, fmtRemaining, hasCrypto, MSG_GENERIC, MSG_NO_CRYPTO, MSG_NOT_FOUND } from "./util";
import { setPasteSource } from "./webmcp";

const MSG_BAD_KEY = "The decryption key in this link is invalid or the paste was altered.";

type State = "loading" | "error" | "confirm" | "password" | "ready";

export default () => {
  // Kept outside the reactive state: Alpine proxies break typed arrays.
  let doc: PasteDoc | null = null;
  let key: Bytes | null = null;
  let timer = 0;
  let id = "";
  let limit = MAX_VIEW_BYTES;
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
  lineCount: 0,
  remaining: "",
  created: "",
  createdISO: "",
  copied: false,
  linkCopied: false,

  async init() {
    // WebMCP read_current_paste reads through this bridge (it never calls load(): no silent burn).
    setPasteSource({
      snapshot: () => ({ state: this.state, burn: this.burned, text: this.text, error: this.error }),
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
      if (meta.version !== 1 || meta.id !== id) throw new Error(MSG_GENERIC);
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
      if (doc.version !== 1 || doc.id !== id) throw new Error(MSG_GENERIC);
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
      flags: { burn: d.burn_after_reading, password: d.password },
    };
    this.busy = true;
    try {
      const text = await decrypt(key, sealed, password, limit);
      this.show(text);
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

  show(text: string) {
    this.text = text;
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
    });
    this.tick();
    timer = window.setInterval(() => this.tick(), 1000);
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
    a.download = `paste-${doc?.id ?? "text"}.txt`;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  clone() {
    try {
      sessionStorage.setItem(CLONE_KEY, this.text);
    } catch {}
    location.href = "/";
  },
  };
};
