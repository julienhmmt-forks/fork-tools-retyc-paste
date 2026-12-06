// Syntax highlighting with highlight.js, without HTML: the token tree it builds is turned
// into DOM nodes (text through createTextNode only), so paste data never goes through an
// HTML parser (strict CSP, docs/SPEC.md §10). highlight.js and its grammars are separate
// chunks, fetched only when a paste is shown.
import type { HLJSApi } from "highlight.js";
import { findLanguage, LANGUAGES, PLAINTEXT, type Language } from "./languages";

/** Texts larger than this are shown without highlighting. */
export const MAX_HIGHLIGHT_BYTES = 512 * 1024;
/** Automatic detection only looks at the start of the text. */
const DETECT_SAMPLE = 16 * 1024;
/** Minimum highlight.js relevance for a detected language: below, the text stays plain. */
const MIN_RELEVANCE = 5;

/** highlight.js token tree (TokenTreeEmitter root): strings and scoped nodes. */
export interface TokenNode {
  scope?: string;
  children: (string | TokenNode)[];
}

let core: Promise<HLJSApi> | null = null;
const loaded = new Map<string, Promise<boolean>>();

function hljs(): Promise<HLJSApi> {
  core ??= import("highlight.js/lib/core").then((m) => {
    const h = m.default;
    h.configure({ ignoreUnescapedHTML: true, throwUnescapedHTML: false });
    return h;
  });
  return core;
}

/** Registers a grammar once; false when it cannot be loaded. */
function register(lang: Language): Promise<boolean> {
  if (!lang.load) return Promise.resolve(false);
  let p = loaded.get(lang.id);
  if (!p) {
    p = Promise.all([hljs(), lang.load()])
      .then(([h, m]) => {
        h.registerLanguage(lang.id, m.default);
        return true;
      })
      .catch(() => false);
    loaded.set(lang.id, p);
  }
  return p;
}

export interface Highlighted {
  /** Language used, undefined when the text stays plain. */
  language?: string;
  /** True when the language was detected rather than given. */
  detected: boolean;
  tree?: TokenNode;
}

/**
 * Highlights text. `language` is the paste's (or implied by its title); undefined asks for
 * automatic detection. Resolves to no tree for plain text, unknown languages and texts over
 * MAX_HIGHLIGHT_BYTES.
 */
export async function highlight(text: string, language: string | undefined): Promise<Highlighted> {
  if (!text || text.length > MAX_HIGHLIGHT_BYTES) return { detected: false };
  let lang = findLanguage(language);
  let detected = false;
  if (language !== undefined && (!lang || lang.id === PLAINTEXT)) return { detected: false };
  const h = await hljs();
  if (!lang) {
    const id = await detect(h, text);
    if (!id) return { detected: false };
    lang = findLanguage(id)!;
    detected = true;
  } else if (!(await register(lang))) {
    return { detected: false };
  }
  const res = h.highlight(text, { language: lang.id, ignoreIllegals: true });
  const tree = (res as unknown as { _emitter?: { root?: TokenNode } })._emitter?.root;
  if (!tree || !Array.isArray(tree.children)) return { detected: false };
  return { language: lang.id, detected, tree };
}

/** Best language for the start of the text among the offered ones, if relevant enough. */
async function detect(h: HLJSApi, text: string): Promise<string | undefined> {
  const candidates = LANGUAGES.filter((l) => l.load && !l.noDetect);
  const ok = await Promise.all(candidates.map(register));
  const subset = candidates.filter((_, i) => ok[i]).map((l) => l.id);
  const sample = text.length > DETECT_SAMPLE ? text.slice(0, text.lastIndexOf("\n", DETECT_SAMPLE) + 1 || DETECT_SAMPLE) : text;
  const res = h.highlightAuto(sample, subset);
  return res.language && res.relevance >= MIN_RELEVANCE ? res.language : undefined;
}

/** highlight.js class names for a scope ("title.function" → "hljs-title function_"). */
export function scopeClasses(scope: string): string[] {
  if (scope.startsWith("language:")) return [];
  return scope
    .split(".")
    .map((part, i) => (i === 0 ? `hljs-${part}` : `${part}${"_".repeat(i)}`))
    .filter((c) => /^[A-Za-z0-9_-]+$/.test(c));
}

/** Builds DOM nodes from a token tree: spans with classes, text as text nodes. */
export function renderTree(tree: TokenNode, doc: Document = document): DocumentFragment {
  const frag = doc.createDocumentFragment();
  const walk = (node: TokenNode, parent: Node) => {
    for (const child of node.children) {
      if (typeof child === "string") {
        parent.appendChild(doc.createTextNode(child));
        continue;
      }
      const classes = child.scope ? scopeClasses(child.scope) : [];
      if (classes.length === 0) {
        walk(child, parent);
        continue;
      }
      const span = doc.createElement("span");
      span.className = classes.join(" ");
      walk(child, span);
      parent.appendChild(span);
    }
  };
  walk(tree, frag);
  return frag;
}
