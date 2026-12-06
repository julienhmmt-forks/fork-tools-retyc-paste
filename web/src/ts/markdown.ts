// Markdown preview (docs/SPEC.md §10) built from marked's lexer tokens into an allowlist of
// elements. Never HTML: raw HTML in the source is shown as text, every text goes through
// createTextNode, and only http(s) and mailto links survive. The tokens come from
// md-worker.ts: marked runs off the main thread, under a deadline.
import type { Token, Tokens } from "marked";

/** URL schemes a link may keep; anything else (javascript:, data:, relative, #fragment) is dropped. */
const SAFE_SCHEMES = new Set(["http:", "https:", "mailto:"]);

/** The absolute, safe form of a link target, or undefined. */
export function safeHref(href: string | undefined): string | undefined {
  if (!href) return undefined;
  try {
    // No base: relative links and fragments (which would replace the key in the URL) fail.
    const u = new URL(href.trim());
    return SAFE_SCHEMES.has(u.protocol) ? u.href : undefined;
  } catch {
    return undefined;
  }
}

const NAMED: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

/** Decodes the character references marked leaves in text (&amp;, &#39;, &#x2014;...). */
export function decodeEntities(s: string): string {
  if (!s.includes("&")) return s;
  return s.replace(/&(#x[0-9a-f]{1,6}|#[0-9]{1,7}|[a-z]{2,6});/gi, (m, e: string) => {
    if (e[0] !== "#") return NAMED[e.toLowerCase()] ?? m;
    const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
    return cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCodePoint(cp) : m;
  });
}

type Highlighter = (code: HTMLElement, text: string, lang: string | undefined) => void;

/** Options of the lexer (md-worker.ts). */
export const LEX_OPTIONS = { gfm: true, breaks: false } as const;

/**
 * Renders marked's lexer tokens into DOM nodes. `highlightCode`, when given, is called for
 * each fenced code block (after it is filled with its text) to colour it.
 */
export function renderMarkdown(tokens: Token[], doc: Document = document, highlightCode?: Highlighter): DocumentFragment {
  const frag = doc.createDocumentFragment();
  const el = <K extends keyof HTMLElementTagNameMap>(tag: K, parent: Node) => parent.appendChild(doc.createElement(tag));
  // Text and link targets carry character references to decode; code spans and raw HTML are
  // shown exactly as written.
  const text = (s: string, parent: Node) => parent.appendChild(doc.createTextNode(decodeEntities(s)));
  const verbatim = (s: string, parent: Node) => parent.appendChild(doc.createTextNode(s));

  const inline = (list: Token[] | undefined, parent: Node, raw = "") => {
    if (!list) {
      text(raw, parent);
      return;
    }
    for (const t of list) {
      switch (t.type) {
        case "text": {
          const tt = t as Tokens.Text;
          inline(tt.tokens, parent, tt.text);
          break;
        }
        case "escape":
          parent.appendChild(doc.createTextNode((t as Tokens.Escape).text));
          break;
        case "strong":
          inline((t as Tokens.Strong).tokens, el("strong", parent));
          break;
        case "em":
          inline((t as Tokens.Em).tokens, el("em", parent));
          break;
        case "del":
          inline((t as Tokens.Del).tokens, el("del", parent));
          break;
        case "codespan":
          verbatim((t as Tokens.Codespan).text, el("code", parent));
          break;
        case "br":
          el("br", parent);
          break;
        case "link": {
          const l = t as Tokens.Link;
          const href = safeHref(decodeEntities(l.href));
          if (!href) {
            inline(l.tokens, parent, l.text);
            break;
          }
          const a = el("a", parent);
          a.href = href;
          a.rel = "noopener noreferrer nofollow";
          a.target = "_blank";
          if (l.title) a.title = decodeEntities(l.title);
          inline(l.tokens, a, l.text);
          break;
        }
        case "image": {
          // Remote images are blocked by the CSP (and would tell their host who reads the
          // paste): show a link to them instead.
          const im = t as Tokens.Image;
          const href = safeHref(decodeEntities(im.href));
          const label = `[image: ${im.text || im.href}]`;
          if (!href) {
            text(label, parent);
            break;
          }
          const a = el("a", parent);
          a.href = href;
          a.rel = "noopener noreferrer nofollow";
          a.target = "_blank";
          text(label, a);
          break;
        }
        default:
          // html, and anything new: its source, as text.
          verbatim(t.raw, parent);
      }
    }
  };

  const block = (list: Token[], parent: Node) => {
    for (const t of list) {
      switch (t.type) {
        case "space":
        case "def":
          break;
        case "heading": {
          const h = t as Tokens.Heading;
          // The page keeps its only h1: Markdown headings start at h2.
          const tag = (["h2", "h3", "h4", "h5", "h6", "h6"] as const)[Math.min(Math.max(h.depth, 1), 6) - 1]!;
          inline(h.tokens, el(tag, parent), h.text);
          break;
        }
        case "paragraph": {
          const p = t as Tokens.Paragraph;
          inline(p.tokens, el("p", parent), p.text);
          break;
        }
        case "text": {
          const tt = t as Tokens.Text;
          inline(tt.tokens, parent, tt.text);
          break;
        }
        case "code": {
          const c = t as Tokens.Code;
          const code = el("code", el("pre", parent));
          code.textContent = c.text;
          highlightCode?.(code, c.text, c.lang?.split(/\s/)[0] || undefined);
          break;
        }
        case "blockquote":
          block((t as Tokens.Blockquote).tokens, el("blockquote", parent));
          break;
        case "hr":
          el("hr", parent);
          break;
        case "list": {
          const l = t as Tokens.List;
          const list = el(l.ordered ? "ol" : "ul", parent);
          if (l.ordered && typeof l.start === "number" && l.start !== 1) (list as HTMLOListElement).start = l.start;
          for (const item of l.items) {
            const li = el("li", list);
            if (item.task) {
              const box = el("input", li);
              box.type = "checkbox";
              box.checked = !!item.checked;
              box.disabled = true;
              li.appendChild(doc.createTextNode(" "));
            }
            block(item.tokens.filter((x) => x.type !== "checkbox"), li);
          }
          break;
        }
        case "table": {
          const tb = t as Tokens.Table;
          const table = el("table", el("div", parent));
          const row = (cells: Tokens.TableCell[], tag: "th" | "td", tr: Node) => {
            cells.forEach((cell, i) => {
              const c = el(tag, tr);
              const align = tb.align[i];
              if (align) c.style.textAlign = align;
              inline(cell.tokens, c, cell.text);
            });
          };
          row(tb.header, "th", el("tr", el("thead", table)));
          const body = el("tbody", table);
          for (const r of tb.rows) row(r, "td", el("tr", body));
          break;
        }
        default:
          // html blocks and unknown tokens: shown as source text.
          verbatim(t.raw, el("p", parent));
      }
    }
  };

  block(tokens, frag);
  return frag;
}
