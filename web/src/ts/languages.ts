// Languages offered for syntax highlighting (docs/SPEC.md §10). Identifiers are the
// stored `language` values (format v2); each grammar is a separate chunk, loaded on demand.
import type { LanguageFn } from "highlight.js";

export interface Language {
  id: string;
  label: string;
  /** File extensions (lowercase, without the dot) and exact file names. */
  ext?: string[];
  names?: string[];
  load?: () => Promise<{ default: LanguageFn }>;
  /** Left out of automatic detection: grammars that match ordinary prose or logs too easily. */
  noDetect?: boolean;
}

/** No highlighting. */
export const PLAINTEXT = "plaintext";

export const LANGUAGES: readonly Language[] = [
  { id: "bash", label: "Bash / Shell", ext: ["sh", "bash", "zsh", "ksh"], names: [".bashrc", ".zshrc", ".profile"], load: () => import("highlight.js/lib/languages/bash") },
  { id: "c", label: "C", ext: ["c", "h"], load: () => import("highlight.js/lib/languages/c") },
  { id: "cpp", label: "C++", ext: ["cpp", "cc", "cxx", "hpp", "hh", "hxx"], load: () => import("highlight.js/lib/languages/cpp") },
  { id: "csharp", label: "C#", ext: ["cs"], load: () => import("highlight.js/lib/languages/csharp") },
  { id: "css", label: "CSS", ext: ["css"], load: () => import("highlight.js/lib/languages/css") },
  { id: "dart", label: "Dart", ext: ["dart"], noDetect: true, load: () => import("highlight.js/lib/languages/dart") },
  { id: "diff", label: "Diff / Patch", ext: ["diff", "patch"], load: () => import("highlight.js/lib/languages/diff") },
  { id: "dockerfile", label: "Dockerfile", ext: ["dockerfile"], names: ["dockerfile", "containerfile"], load: () => import("highlight.js/lib/languages/dockerfile") },
  { id: "elixir", label: "Elixir", ext: ["ex", "exs"], noDetect: true, load: () => import("highlight.js/lib/languages/elixir") },
  { id: "go", label: "Go", ext: ["go"], load: () => import("highlight.js/lib/languages/go") },
  { id: "graphql", label: "GraphQL", ext: ["graphql", "gql"], noDetect: true, load: () => import("highlight.js/lib/languages/graphql") },
  { id: "haskell", label: "Haskell", ext: ["hs"], noDetect: true, load: () => import("highlight.js/lib/languages/haskell") },
  { id: "http", label: "HTTP", ext: ["http"], noDetect: true, load: () => import("highlight.js/lib/languages/http") },
  { id: "ini", label: "INI / TOML", ext: ["ini", "toml", "cfg", "conf", "editorconfig"], names: [".gitconfig"], load: () => import("highlight.js/lib/languages/ini") },
  { id: "java", label: "Java", ext: ["java"], load: () => import("highlight.js/lib/languages/java") },
  { id: "javascript", label: "JavaScript", ext: ["js", "mjs", "cjs", "jsx"], load: () => import("highlight.js/lib/languages/javascript") },
  { id: "json", label: "JSON", ext: ["json", "jsonc", "json5", "geojson"], load: () => import("highlight.js/lib/languages/json") },
  { id: "kotlin", label: "Kotlin", ext: ["kt", "kts"], load: () => import("highlight.js/lib/languages/kotlin") },
  { id: "latex", label: "LaTeX", ext: ["tex", "sty", "cls"], noDetect: true, load: () => import("highlight.js/lib/languages/latex") },
  { id: "lua", label: "Lua", ext: ["lua"], noDetect: true, load: () => import("highlight.js/lib/languages/lua") },
  { id: "makefile", label: "Makefile", ext: ["mk", "mak"], names: ["makefile", "gnumakefile"], noDetect: true, load: () => import("highlight.js/lib/languages/makefile") },
  { id: "markdown", label: "Markdown", ext: ["md", "markdown", "mdx"], load: () => import("highlight.js/lib/languages/markdown") },
  { id: "nginx", label: "Nginx", names: ["nginx.conf"], noDetect: true, load: () => import("highlight.js/lib/languages/nginx") },
  { id: "objectivec", label: "Objective-C", ext: ["m", "mm"], noDetect: true, load: () => import("highlight.js/lib/languages/objectivec") },
  { id: "perl", label: "Perl", ext: ["pl", "pm"], noDetect: true, load: () => import("highlight.js/lib/languages/perl") },
  { id: "php", label: "PHP", ext: ["php"], load: () => import("highlight.js/lib/languages/php") },
  { id: "powershell", label: "PowerShell", ext: ["ps1", "psm1", "psd1"], noDetect: true, load: () => import("highlight.js/lib/languages/powershell") },
  { id: "properties", label: "Properties / .env", ext: ["properties", "env"], names: [".env"], noDetect: true, load: () => import("highlight.js/lib/languages/properties") },
  { id: "protobuf", label: "Protocol Buffers", ext: ["proto"], noDetect: true, load: () => import("highlight.js/lib/languages/protobuf") },
  { id: "python", label: "Python", ext: ["py", "pyw", "pyi"], load: () => import("highlight.js/lib/languages/python") },
  { id: "r", label: "R", ext: ["r"], noDetect: true, load: () => import("highlight.js/lib/languages/r") },
  { id: "ruby", label: "Ruby", ext: ["rb", "gemspec"], names: ["gemfile", "rakefile"], load: () => import("highlight.js/lib/languages/ruby") },
  { id: "rust", label: "Rust", ext: ["rs"], load: () => import("highlight.js/lib/languages/rust") },
  { id: "scala", label: "Scala", ext: ["scala", "sc"], noDetect: true, load: () => import("highlight.js/lib/languages/scala") },
  { id: "scss", label: "SCSS", ext: ["scss"], noDetect: true, load: () => import("highlight.js/lib/languages/scss") },
  { id: "sql", label: "SQL", ext: ["sql"], load: () => import("highlight.js/lib/languages/sql") },
  { id: "swift", label: "Swift", ext: ["swift"], noDetect: true, load: () => import("highlight.js/lib/languages/swift") },
  { id: "typescript", label: "TypeScript", ext: ["ts", "tsx", "mts", "cts"], load: () => import("highlight.js/lib/languages/typescript") },
  { id: "xml", label: "HTML / XML", ext: ["html", "htm", "xhtml", "xml", "svg", "xsd", "xsl", "plist", "csproj", "vue"], load: () => import("highlight.js/lib/languages/xml") },
  { id: "yaml", label: "YAML", ext: ["yaml", "yml"], load: () => import("highlight.js/lib/languages/yaml") },
  { id: PLAINTEXT, label: "Plain text", ext: ["txt", "text", "log"] },
];

const BY_ID = new Map(LANGUAGES.map((l) => [l.id, l]));

/** Common names that are not ids (other tools' identifiers). */
const ALIASES: Record<string, string> = {
  sh: "bash", shell: "bash", zsh: "bash", console: "bash", "c++": "cpp", "c#": "csharp", cs: "csharp",
  docker: "dockerfile", golang: "go", js: "javascript", jsx: "javascript", ts: "typescript", tsx: "typescript",
  py: "python", python3: "python", rb: "ruby", rs: "rust", yml: "yaml", md: "markdown", html: "xml", svg: "xml",
  toml: "ini", patch: "diff", text: PLAINTEXT, txt: PLAINTEXT, plain: PLAINTEXT, none: PLAINTEXT, kt: "kotlin",
  ps1: "powershell", pwsh: "powershell", tex: "latex", make: "makefile", objc: "objectivec", proto: "protobuf",
};

/** The supported language for a stored identifier, or undefined when unknown. */
export function findLanguage(id: string | undefined): Language | undefined {
  if (!id) return undefined;
  const k = id.toLowerCase();
  return BY_ID.get(k) ?? BY_ID.get(ALIASES[k] ?? "");
}

/** Language implied by a title that looks like a file name, e.g. "main.go" or "Dockerfile". */
export function languageFromTitle(title: string | undefined): Language | undefined {
  const name = (title ?? "").trim().toLowerCase().split(/[\\/]/).pop() ?? "";
  if (!name) return undefined;
  for (const l of LANGUAGES) if (l.names?.includes(name)) return l;
  const dot = name.lastIndexOf(".");
  if (dot < 0 || dot === name.length - 1) return undefined;
  const ext = name.slice(dot + 1);
  return LANGUAGES.find((l) => l.ext?.includes(ext));
}

/**
 * Extensions a download keeps: those of the offered languages, except the ones a browser or
 * the system runs when the file is opened (an HTML page, an SVG, Windows Script Host's .js).
 */
const ACTIVE_EXT = new Set(["html", "htm", "xhtml", "svg", "js"]);
const KEPT_EXT = new Set(LANGUAGES.flatMap((l) => l.ext ?? []).filter((e) => !ACTIVE_EXT.has(e)));

/**
 * File name for a download: the title made safe for file systems, ".txt" appended unless it
 * ends with a known, inert extension (`main.go` stays, `run.bat` becomes `run.bat.txt`);
 * `paste-<id>.txt` without a title. The title is written by whoever made the paste.
 */
export function downloadName(title: string | undefined, id: string): string {
  let name = (title ?? "")
    .replace(/[\\/:*?"<>|\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]+/g, "_")
    .replace(/^[\s.]+|[\s.]+$/g, "")
    .slice(0, 200);
  if (!name) return `paste-${id || "text"}.txt`;
  const ext = /\.([^.]+)$/.exec(name)?.[1]?.toLowerCase();
  if (!ext || !KEPT_EXT.has(ext)) name += ".txt";
  return name;
}
