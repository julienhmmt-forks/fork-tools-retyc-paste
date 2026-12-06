import Alpine from "@alpinejs/csp";
import aiSetup from "./aisetup";
import create from "./create";
import { copyText } from "./util";
import view from "./view";
import { browserEnv, initWebMCP } from "./webmcp";

Alpine.data("aiSetup", aiSetup);
Alpine.data("create", create);
Alpine.data("view", view);
// Header: below the sm breakpoint the nav collapses behind a menu toggle.
interface SiteNav {
  open: boolean;
  readonly isClosed: boolean;
  readonly expanded: string;
  toggle(): void;
  close(): void;
}
Alpine.data("siteNav", (): SiteNav => ({
  open: false,
  get isClosed() {
    return !this.open;
  },
  get expanded() {
    return String(this.open);
  },
  toggle() {
    this.open = !this.open;
  },
  close() {
    this.open = false;
  },
}));
Alpine.data("themeToggle", () => ({
  toggle() {
    const dark = document.documentElement.classList.toggle("dark");
    try {
      localStorage.setItem("theme", dark ? "dark" : "light");
    } catch {}
  },
}));

// Docs: examples name the public instance in the HTML (crawlable); a
// self-hosted instance shows its own origin instead. Copy buttons on code blocks.
const PUBLIC_ORIGIN = "https://paste.retyc.com";
if (location.origin !== PUBLIC_ORIGIN) {
  document.querySelectorAll<HTMLElement>(".codeblock pre").forEach((pre) => {
    const el = pre.querySelector("code") ?? pre;
    el.textContent = (el.textContent ?? "").replaceAll(PUBLIC_ORIGIN, location.origin);
  });
}
document.addEventListener("click", async (e) => {
  const btn = (e.target as Element).closest<HTMLElement>(".codeblock button");
  if (!btn) return;
  const label = btn.querySelector("[data-label]");
  if (await copyText(btn.parentElement?.querySelector("pre")?.textContent ?? "") && label) {
    const prev = label.textContent;
    label.textContent = "Copied";
    setTimeout(() => (label.textContent = prev), 1500);
  }
});

Alpine.start();
initWebMCP(browserEnv());
