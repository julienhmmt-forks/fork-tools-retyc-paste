import { expect, test } from "bun:test";
import { Window } from "happy-dom";
import { Lexer } from "marked";
import { decodeEntities, LEX_OPTIONS, renderMarkdown, safeHref } from "../src/ts/markdown";

const doc = new Window().document as unknown as Document;
async function md(src: string): Promise<HTMLElement> {
  const div = doc.createElement("div");
  div.appendChild(renderMarkdown(Lexer.lex(src, LEX_OPTIONS), doc));
  return div;
}

const ALLOWED = new Set(["H2", "H3", "H4", "H5", "H6", "P", "STRONG", "EM", "DEL", "CODE", "PRE", "BR", "A", "BLOCKQUOTE", "HR", "UL", "OL", "LI", "INPUT", "DIV", "TABLE", "THEAD", "TBODY", "TR", "TH", "TD"]);

test("renders common Markdown", async () => {
  const d = await md("# Title\n\nSome **bold**, *em*, ~~del~~ and `code`.\n\n- [x] done\n- todo\n\n1. one\n\n> quote\n\n```go\nfunc main() {}\n```\n\n| a | b |\n|:-|-:|\n| 1 | 2 |\n");
  expect(d.querySelector("h1")).toBeNull();
  expect(d.querySelector("h2")?.textContent).toBe("Title");
  expect(d.querySelector("strong")?.textContent).toBe("bold");
  expect(d.querySelector("p code")?.textContent).toBe("code");
  expect((d.querySelector("input") as HTMLInputElement).checked).toBe(true);
  expect(d.querySelector("blockquote p")?.textContent).toBe("quote");
  expect(d.querySelector("pre code")?.textContent).toBe("func main() {}");
  expect((d.querySelector("td:last-child") as HTMLElement).style.textAlign).toBe("right");
});

test("raw HTML stays text and only safe links survive", async () => {
  const d = await md(
    '<script>alert(1)</script>\n\nHi <img src=x onerror=alert(1)> [a](javascript:alert(1)) [b](#key) [c](https://retyc.com/) ![i](https://evil.example/t.png) <a href="https://x">y</a>\n',
  );
  for (const el of d.querySelectorAll("*")) {
    expect(ALLOWED.has(el.tagName)).toBe(true);
    for (const a of el.attributes) expect(["href", "rel", "target", "title", "type", "disabled", "style", "start"]).toContain(a.name);
  }
  expect(d.textContent).toContain("<script>alert(1)</script>");
  expect(d.textContent).toContain("<img src=x onerror=alert(1)>");
  const hrefs = [...d.querySelectorAll("a")].map((a) => a.getAttribute("href"));
  expect(hrefs).toEqual(["https://retyc.com/", "https://evil.example/t.png"]);
  for (const a of d.querySelectorAll("a")) expect(a.getAttribute("rel")).toBe("noopener noreferrer nofollow");
  expect(d.querySelector("img")).toBeNull();
});

test("safeHref", () => {
  expect(safeHref("https://a.b/c")).toBe("https://a.b/c");
  expect(safeHref("mailto:a@b.c")).toBe("mailto:a@b.c");
  expect(safeHref(" JavaScript:alert(1)")).toBeUndefined();
  expect(safeHref("data:text/html,x")).toBeUndefined();
  expect(safeHref("/relative")).toBeUndefined();
  expect(safeHref("#frag")).toBeUndefined();
});

test("decodeEntities", () => {
  expect(decodeEntities("a &amp; b &lt;x&gt; &#39;q&#39; &#x2014; &bogus; &#0;")).toBe("a & b <x> 'q' — &bogus; &#0;");
});

test("code spans and raw HTML keep their character references, links decode them", async () => {
  const d = await md('`&lt;b&gt;` and <b>&amp;</b> [l](https://a.b/?x=1&amp;y=2 "say &quot;hi&quot;")\n\n<div>&lt;</div>\n');
  expect(d.querySelector("code")?.textContent).toBe("&lt;b&gt;");
  // Inline tags are tokens of their own: the text between them is ordinary text.
  expect(d.querySelector("p")?.textContent).toContain("<b>&</b>");
  const a = d.querySelector("a") as HTMLAnchorElement;
  expect(a.getAttribute("href")).toBe("https://a.b/?x=1&y=2");
  expect(a.title).toBe('say "hi"');
  expect(d.textContent).toContain("<div>&lt;</div>");
});

test("an encoded javascript: scheme is still dropped", async () => {
  const d = await md("[x](&#106;avascript:alert(1)) [y](java&#115;cript:alert(1))");
  expect(d.querySelector("a")).toBeNull();
});
