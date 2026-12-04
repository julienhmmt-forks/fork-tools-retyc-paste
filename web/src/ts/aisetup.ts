// "Use with AI" dialog, opened from the header on every page: a native <dialog> (focus trap and
// Escape for free) with one short setup per assistant. The MCP URL is the
// origin serving the page, so a self-hosted instance shows its own address.
import { copyText } from "./util";

export const TABS = ["claude", "chatgpt", "claude-code", "cursor", "vscode"] as const;
export type Tab = (typeof TABS)[number];

export const mcpURL = (origin: string): string => `${origin.replace(/\/+$/, "")}/mcp`;

interface AISetup {
  tab: Tab;
  copied: boolean;
  url: string;
  $refs: Record<string, HTMLElement>;
  $el: HTMLElement;
}

export default () => ({
  tab: "claude" as Tab,
  copied: false,
  url: mcpURL(location.origin),

  init(this: AISetup) {
    const self = this as unknown as { open(): void };
    // The trigger lives in the header, outside this component's scope.
    document.addEventListener("click", (e) => {
      const trigger = (e.target as Element).closest("[data-open-ai]");
      if (!trigger) return;
      e.preventDefault(); // links keep an href for crawlers and no-JS visitors
      self.open();
    });
    if (location.hash === "#use-with-ai") self.open();
  },
  open(this: AISetup) {
    (this.$refs.dialog as HTMLDialogElement).showModal();
  },
  close(this: AISetup) {
    (this.$refs.dialog as HTMLDialogElement).close();
  },
  // A click on the backdrop targets the <dialog> itself, not its content.
  backdrop(this: AISetup, e: MouseEvent) {
    if (e.target === this.$refs.dialog) (this.$refs.dialog as HTMLDialogElement).close();
  },
  select(this: AISetup, e: Event) {
    const t = (e.currentTarget as HTMLElement).dataset.tab as Tab;
    if (TABS.includes(t)) this.tab = t;
  },
  // Arrow keys move between tabs (WAI-ARIA tabs pattern).
  keynav(this: AISetup, e: KeyboardEvent) {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    this.tab = TABS[(TABS.indexOf(this.tab) + step + TABS.length) % TABS.length] ?? "claude";
    this.$el.querySelector<HTMLElement>(`[data-tab="${this.tab}"]`)?.focus();
  },
  async copyURL(this: AISetup) {
    if (await copyText(this.url)) {
      this.copied = true;
      setTimeout(() => (this.copied = false), 1500);
    }
  },

  get isClaude() { return this.tab === "claude"; },
  get isChatGPT() { return this.tab === "chatgpt"; },
  get isClaudeCode() { return this.tab === "claude-code"; },
  get isCursor() { return this.tab === "cursor"; },
  get isVSCode() { return this.tab === "vscode"; },
  get claudeTabIndex() { return this.tab === "claude" ? 0 : -1; },
  get chatgptTabIndex() { return this.tab === "chatgpt" ? 0 : -1; },
  get claudeCodeTabIndex() { return this.tab === "claude-code" ? 0 : -1; },
  get cursorTabIndex() { return this.tab === "cursor" ? 0 : -1; },
  get vscodeTabIndex() { return this.tab === "vscode" ? 0 : -1; },
  get notCopied() { return !this.copied; },
  get claudeCodeCmd() { return `claude mcp add --transport http retyc-paste ${this.url}`; },
  get cursorJSON() { return JSON.stringify({ mcpServers: { "retyc-paste": { url: this.url } } }, null, 2); },
  get vscodeJSON() {
    return JSON.stringify({ mcpServers: { "retyc-paste": { type: "http", url: this.url } } }, null, 2);
  },
});
