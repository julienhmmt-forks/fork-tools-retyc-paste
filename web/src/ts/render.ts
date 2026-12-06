// Safe rendering of a paste, shared by the viewer and the editor's preview (docs/SPEC.md §10):
// highlighting and Markdown are built as DOM nodes, never HTML. highlight.js, the grammars and
// the Markdown renderer are separate chunks, loaded only when something is shown.
import type { Token } from "marked";
import { findLanguage, PLAINTEXT } from "./languages";

/** Markdown larger than this is shown as source only. */
export const MAX_PREVIEW_CHARS = 512 * 1024;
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

/** True when the text is Markdown (by its language) and small enough to be previewed. */
export function canPreviewMarkdown(text: string, language: string | undefined): boolean {
  return findLanguage(language)?.id === "markdown" && text.length <= MAX_PREVIEW_CHARS;
}

/**
 * Renders Markdown into `el` (its `data-worker` names the lexer's script). Rejects when the
 * lexer fails or runs out of time; `el` is left untouched then. `current` is asked before
 * filling `el`: false drops a result that came too late.
 */
export async function renderMarkdownInto(el: HTMLElement, text: string, current: () => boolean = () => true): Promise<void> {
  const [tokens, { renderMarkdown }, { highlight, renderTree }] = await Promise.all([
    lexMarkdown(text, el.dataset.worker),
    import("./markdown"),
    import("./highlight"),
  ]);
  if (!current()) return;
  el.replaceChildren(
    renderMarkdown(tokens, document, (code, src, lang) => {
      void highlight(src, findLanguage(lang)?.id ?? PLAINTEXT).then((r) => r.tree && current() && code.replaceChildren(renderTree(r.tree)));
    }),
  );
}

/**
 * Highlights text into `el`. Resolves to the language used and whether it was detected, or
 * undefined when the text stays plain (unknown language, too large, chunk that cannot load,
 * or `current` returning false).
 */
export async function highlightInto(
  el: HTMLElement,
  text: string,
  language: string | undefined,
  current: () => boolean = () => true,
): Promise<{ language: string; detected: boolean } | undefined> {
  try {
    const { highlight, renderTree } = await import("./highlight");
    const r = await highlight(text, language);
    if (!r.tree || !r.language || !current()) return undefined;
    el.replaceChildren(renderTree(r.tree));
    return { language: r.language, detected: r.detected };
  } catch {
    // Highlighting is cosmetic: on any failure the text stays plain.
    return undefined;
  }
}
