import { expect, test } from "bun:test";
import { Window } from "happy-dom";
import { highlight, MAX_HIGHLIGHT_BYTES, renderTree, scopeClasses } from "../src/ts/highlight";
import { downloadName, findLanguage, languageFromTitle, LANGUAGES } from "../src/ts/languages";

const doc = new Window().document as unknown as Document;

test("language ids are valid v2 identifiers and unique", () => {
  const ids = LANGUAGES.map((l) => l.id);
  expect(new Set(ids).size).toBe(ids.length);
  for (const id of ids) expect(id).toMatch(/^[a-z0-9][a-z0-9+#._-]{0,31}$/);
});

test("findLanguage resolves ids and aliases", () => {
  expect(findLanguage("go")?.id).toBe("go");
  expect(findLanguage("golang")?.id).toBe("go");
  expect(findLanguage("c++")?.id).toBe("cpp");
  expect(findLanguage("patch")?.id).toBe("diff");
  expect(findLanguage("cobol")).toBeUndefined();
  expect(findLanguage(undefined)).toBeUndefined();
});

test("languageFromTitle uses the extension or the file name", () => {
  expect(languageFromTitle("main.go")?.id).toBe("go");
  expect(languageFromTitle("src/App.TSX")?.id).toBe("typescript");
  expect(languageFromTitle("Dockerfile")?.id).toBe("dockerfile");
  expect(languageFromTitle("fix.patch")?.id).toBe("diff");
  expect(languageFromTitle("server.log")?.id).toBe("plaintext");
  expect(languageFromTitle("Meeting notes")).toBeUndefined();
  expect(languageFromTitle("archive.")).toBeUndefined();
});

test("downloadName sanitizes the title", () => {
  expect(downloadName("main.go", "id")).toBe("main.go");
  expect(downloadName("Meeting notes", "id")).toBe("Meeting notes.txt");
  expect(downloadName("../../etc/passwd", "id")).toBe("_.._etc_passwd.txt");
  expect(downloadName('a<b>:"c".sh', "id")).toBe("a_b_c_.sh");
  expect(downloadName("...", "AbC")).toBe("paste-AbC.txt");
  expect(downloadName(undefined, "AbC")).toBe("paste-AbC.txt");
  expect(downloadName("Fix.PATCH", "id")).toBe("Fix.PATCH");
  expect(downloadName("notes.txt", "id")).toBe("notes.txt");
  for (const t of ["invoice.bat", "update.html", "x.desktop", "a.svg", "run.js", "setup.exe", "v1.2"]) expect(downloadName(t, "id")).toBe(`${t}.txt`);
  expect(downloadName("report\u202etxt.exe", "id")).toBe("report_txt.exe.txt");
});

test("scopeClasses follows highlight.js naming and drops odd scopes", () => {
  expect(scopeClasses("keyword")).toEqual(["hljs-keyword"]);
  expect(scopeClasses("title.function.invoke")).toEqual(["hljs-title", "function_", "invoke__"]);
  expect(scopeClasses("language:xml")).toEqual([]);
  expect(scopeClasses('x" onclick="y')).toEqual([]);
});

test("highlight builds text nodes only, never markup from the paste", async () => {
  const src = 'package main\n\n// <img src=x onerror=alert(1)>\nfunc main() { println("<b>&amp;</b>") }\n';
  const r = await highlight(src, "go");
  expect(r.language).toBe("go");
  expect(r.detected).toBe(false);
  const code = doc.createElement("code");
  code.appendChild(renderTree(r.tree!, doc));
  expect(code.textContent).toBe(src);
  expect(code.querySelector("img, b")).toBeNull();
  expect(code.querySelector(".hljs-keyword")?.textContent).toBe("package");
  for (const el of code.querySelectorAll("*")) {
    expect(el.tagName).toBe("SPAN");
    expect([...el.attributes].map((a) => a.name)).toEqual(["class"]);
  }
});

test("diff lines are marked", async () => {
  const r = await highlight("--- a\n+++ b\n@@ -1 +1 @@\n-old\n+new\n", "diff");
  const code = doc.createElement("code");
  code.appendChild(renderTree(r.tree!, doc));
  expect(code.querySelector(".hljs-deletion")?.textContent).toContain("-old");
  expect(code.querySelector(".hljs-addition")?.textContent).toContain("+new");
});

test("detection is conservative", async () => {
  const go = await highlight('package main\n\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("hi")\n}\n', undefined);
  expect(go).toMatchObject({ language: "go", detected: true });
  const prose = await highlight("Hi,\nThe meeting is moved to Thursday at 3pm. Please bring your notes.\nThanks!\n", undefined);
  expect(prose.language).toBeUndefined();
});

test("plain text, unknown languages and huge texts are not highlighted", async () => {
  expect((await highlight("x = 1", "plaintext")).tree).toBeUndefined();
  expect((await highlight("x = 1", "cobol")).tree).toBeUndefined();
  expect((await highlight("x".repeat(MAX_HIGHLIGHT_BYTES + 1), "go")).tree).toBeUndefined();
});
