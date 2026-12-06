// Build the frontend into web/dist: bundle JS, run Tailwind, render HTML pages, hash + precompress assets.
import { createHash } from "node:crypto";
import { brotliCompressSync, constants } from "node:zlib";
import { cp, mkdir, readdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const src = join(root, "src");
const dist = join(root, "dist");
const tmp = join(root, ".build");

const log = (...a: unknown[]) => console.log(...a);
const hash = (b: string | Uint8Array) => createHash("sha256").update(b).digest("hex").slice(0, 10);

/** Written to dist/assets with a content hash; returns its public URL. */
async function emit(name: string, ext: string, data: string | Uint8Array): Promise<string> {
  const file = `assets/${name}-${hash(data)}.${ext}`;
  await Bun.write(join(dist, file), data);
  return "/" + file;
}

async function cleanDist() {
  await mkdir(dist, { recursive: true });
  for (const f of await readdir(dist)) if (f !== ".gitkeep") await rm(join(dist, f), { recursive: true, force: true });
  await rm(tmp, { recursive: true, force: true });
  await mkdir(tmp, { recursive: true });
}

/**
 * Bundles an entry point. With `split`, dynamic imports (highlight.js grammars, marked)
 * become chunks loaded on demand, written to dist/assets under content-hashed names that the
 * entry imports relatively.
 */
async function bundle(entry: string, name: string, split = false): Promise<string> {
  const outdir = join(tmp, "js", name);
  const out = await Bun.build({
    entrypoints: [join(src, "ts", entry)],
    outdir,
    naming: { entry: `${name}.js`, chunk: "chunk-[hash].[ext]" },
    splitting: split,
    minify: true,
    target: "browser",
    format: "esm",
    // Alpine's CSP build enumerates window globals; some (fenced frames) throw in Chromium.
    plugins: [
      {
        name: "alpine-globals-fix",
        setup(b) {
          b.onLoad({ filter: /@alpinejs\/csp\/dist\/module\.esm\.js$/ }, async ({ path }) => {
            const needle = 'key === "styleMedia" || key === "sharedStorage"';
            const src = await Bun.file(path).text();
            if (!src.includes(needle)) throw new Error("alpine-globals-fix: upstream Alpine changed, patch no longer applies");
            const patched = src.replace(
              needle,
              needle + ' || key === "fence" || key === "Fence" || key === "FencedFrameConfig" || key === "HTMLFencedFrameElement"',
            );
            if (patched === src) throw new Error("alpine-globals-fix: replacement did not happen");
            return { contents: patched, loader: "js" };
          });
        },
      },
    ],
  });
  if (!out.success) {
    for (const l of out.logs) console.error(l);
    throw new Error("JS build failed");
  }
  for (const o of out.outputs) {
    if (o.kind !== "chunk") continue;
    const file = o.path.slice(outdir.length + 1);
    if (!/^chunk-[a-z0-9]+\.js$/.test(file)) throw new Error(`unexpected chunk name ${file}`);
    await Bun.write(join(dist, "assets", file), await Bun.file(o.path).text());
  }
  return emit(name, "js", await Bun.file(join(outdir, `${name}.js`)).text());
}

async function css(): Promise<{ url: string; fonts: Record<string, string> }> {
  const outFile = join(tmp, "app.css");
  const p = Bun.spawn(
    ["bun", "--bun", join(root, "node_modules/.bin/tailwindcss"), "-i", join(src, "css/main.css"), "-o", outFile, "--minify"],
    { cwd: root, stdout: "inherit", stderr: "inherit" },
  );
  if ((await p.exited) !== 0) throw new Error("Tailwind failed");
  let text = await Bun.file(outFile).text();
  const fonts: Record<string, string> = {};
  for (const w of ["400", "500", "700"]) {
    const data = new Uint8Array(await Bun.file(join(root, `node_modules/@fontsource/dm-sans/files/dm-sans-latin-${w}-normal.woff2`)).arrayBuffer());
    const url = await emit(`dm-sans-${w}`, "woff2", data);
    fonts[w] = url;
    text = text.replaceAll(`/assets/fonts/dm-sans-${w}.woff2`, url);
  }
  return { url: await emit("app", "css", text), fonts };
}

// ---------- Templates ----------
interface IconSet {
  width?: number;
  icons: Record<string, { body: string; width?: number }>;
  aliases?: Record<string, { parent: string }>;
}
const lucide = (await Bun.file(join(root, "node_modules/@iconify-json/lucide/icons.json")).json()) as IconSet;
const simple = (await Bun.file(join(root, "node_modules/@iconify-json/simple-icons/icons.json")).json()) as IconSet;

function icon(spec: string, cls = ""): string {
  const [set, name] = spec.includes(":") ? (spec.split(":") as [string, string]) : (["lucide", spec] as const);
  const data = set === "si" ? simple : lucide;
  const ic = data.icons[name] ?? data.icons[data.aliases?.[name]?.parent ?? ""];
  if (!ic) throw new Error(`unknown icon ${spec}`);
  const fill = set === "si" ? ' fill="currentColor"' : "";
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${ic.width ?? data.width ?? 24} ${data.width ?? 24}" class="${cls}" aria-hidden="true"${fill}>${ic.body}</svg>`;
}

interface Page {
  src: string;
  out: string;
  /** Public path, for the canonical URL and the sitemap; unset for pages that are not indexed. */
  path?: string;
  title: string;
  description: string;
  robots?: string;
  /** Builds the JSON-LD graph of the page from its rendered content. */
  jsonld?: (content: string) => object[];
}
/** Replaced by the server with its public origin (internal/server/static.go). */
const ORIGIN = "%%ORIGIN%%";

const RETYC = {
  "@type": "Organization",
  "@id": "https://retyc.com/#organization",
  name: "Retyc",
  url: "https://retyc.com/",
  logo: { "@type": "ImageObject", url: `${ORIGIN}/icon-512.png`, width: 512, height: 512 },
};
const SITE = { "@type": "WebSite", "@id": `${ORIGIN}/#website`, name: "retyc-paste", url: `${ORIGIN}/`, publisher: { "@id": RETYC["@id"] } };
const breadcrumb = (name: string, path: string) => ({
  "@type": "BreadcrumbList",
  itemListElement: [
    { "@type": "ListItem", position: 1, name: "retyc-paste", item: `${ORIGIN}/` },
    { "@type": "ListItem", position: 2, name, item: `${ORIGIN}${path}` },
  ],
});
const text = (html: string) =>
  html
    .replace(/<svg[\s\S]*?<\/svg>/g, "")
    .replace(/<[^>]+>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
/** FAQ entries read from the visible #faq section (h3 question, following p answer). */
function faq(content: string): object {
  const section = content.match(/<section id="faq"[\s\S]*?<\/section>/)?.[0] ?? "";
  const items = [...section.matchAll(/<h3>([\s\S]*?)<\/h3>\s*<p>([\s\S]*?)<\/p>/g)];
  if (items.length < 3) throw new Error("about: FAQ section not found");
  return {
    "@type": "FAQPage",
    "@id": `${ORIGIN}/about#faq`,
    mainEntity: items.map((m) => ({ "@type": "Question", name: text(m[1]!), acceptedAnswer: { "@type": "Answer", text: text(m[2]!) } })),
  };
}

const pages: Page[] = [
  {
    src: "index",
    out: "index.html",
    path: "/",
    title: "Encrypted text sharing for humans and AI — retyc-paste",
    description:
      "Zero-knowledge encrypted pastebin: share code, logs and notes securely, burn after reading. A PrivateBin alternative with MCP for AI assistants.",
    jsonld: () => [
      SITE,
      {
        "@type": "WebApplication",
        "@id": `${ORIGIN}/#app`,
        name: "retyc-paste",
        url: `${ORIGIN}/`,
        description:
          "Zero-knowledge encrypted pastebin: text is encrypted in the browser and the key never reaches the server. Burn after reading, expiry, password, REST API and an MCP server for AI assistants.",
        applicationCategory: "DeveloperApplication",
        applicationSubCategory: "UtilitiesApplication",
        operatingSystem: "Any",
        browserRequirements: "Requires JavaScript and the Web Crypto API.",
        isAccessibleForFree: true,
        offers: { "@type": "Offer", price: "0", priceCurrency: "EUR" },
        image: `${ORIGIN}/og.png`,
        license: "https://www.gnu.org/licenses/agpl-3.0.html",
        sameAs: ["https://github.com/retyc/retyc-paste"],
        author: RETYC,
        publisher: { "@id": RETYC["@id"] },
      },
    ],
  },
  {
    src: "about",
    out: "about.html",
    path: "/about",
    title: "How zero-knowledge encryption works — retyc-paste",
    description:
      "How retyc-paste encrypts your text in the browser with AES-256-GCM so the server never sees it, its limits, an FAQ and how to self-host it.",
    jsonld: (content) => [
      { "@type": "AboutPage", "@id": `${ORIGIN}/about`, url: `${ORIGIN}/about`, name: "About retyc-paste", isPartOf: SITE, publisher: RETYC },
      breadcrumb("About", "/about"),
      faq(content),
    ],
  },
  {
    src: "docs",
    out: "docs.html",
    path: "/docs",
    title: "MCP for AI assistants, curl and API docs — retyc-paste",
    description:
      "Connect Claude, ChatGPT, Cursor or VS Code to the retyc-paste MCP server, share text with one curl command, or use the REST API and encrypted CLI.",
    jsonld: () => [
      {
        "@type": "TechArticle",
        "@id": `${ORIGIN}/docs`,
        url: `${ORIGIN}/docs`,
        headline: "retyc-paste documentation: MCP for AI assistants, curl and REST API",
        description:
          "Connect AI assistants to the retyc-paste MCP server, share text with curl, and use the REST API, the end-to-end encrypted CLI and the local MCP server.",
        inLanguage: "en",
        image: `${ORIGIN}/og.png`,
        isPartOf: SITE,
        author: RETYC,
        publisher: RETYC,
      },
      breadcrumb("Docs", "/docs"),
    ],
  },
  {
    src: "paste",
    out: "paste.html",
    title: "Encrypted paste — retyc-paste",
    robots: "noindex, nofollow, noarchive",
    description: "Someone shared an encrypted paste with you. It is decrypted in your browser: the key in the link never reaches the server.",
  },
  {
    src: "404",
    out: "404.html",
    title: "Page not found — retyc-paste",
    description: "This page does not exist. retyc-paste is a zero-knowledge encrypted pastebin for humans and AI assistants.",
  },
];
for (const p of pages) {
  if (p.title.length > 60 || !p.title.endsWith(" — retyc-paste")) throw new Error(`${p.out}: title must be ≤ 60 chars, brand last`);
  if (p.description.length > 155) throw new Error(`${p.out}: description is ${p.description.length} chars (max 155)`);
}

async function renderPages(urls: { css: string; app: string; theme: string; mdWorker: string; fonts: Record<string, string> }) {
  const read = (p: string) => Bun.file(join(src, p)).text();
  const layout = await read("layout.html");
  const partials: Record<string, string> = {
    header: await read("partials/header.html"),
    footer: await read("partials/footer.html"),
    "ai-dialog": await read("partials/ai-dialog.html"),
    "qr-dialog": await read("partials/qr-dialog.html"),
  };
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
  const expand = (html: string): string =>
    html
      .replace(/\{\{partial:([\w-]+)\}\}/g, (_, n: string) => expand(partials[n] ?? ""))
      .replace(/\{\{i ([\w:-]+)(?: ([^}]*))?\}\}/g, (_, n: string, c?: string) => icon(n, c));
  for (const p of pages) {
    const content = await read(`pages/${p.src}.html`);
    let html = layout.replace("{{content}}", content);
    // JSON-LD is data, not script: script-src 'self' does not apply to it. "<" is escaped so
    // the text can never close the element.
    const ld = p.jsonld
      ? `<script type="application/ld+json">${JSON.stringify({ "@context": "https://schema.org", "@graph": p.jsonld(content) }).replace(/</g, "\\u003c")}</script>`
      : "";
    html = expand(html)
      .replaceAll("{{title}}", esc(p.title))
      .replaceAll("{{description}}", esc(p.description))
      .replaceAll("{{robots}}", p.robots ?? (p.path ? "index, follow" : "noindex, nofollow"))
      .replace("{{canonical}}", p.path ? `<link rel="canonical" href="${ORIGIN}${p.path}">` : "")
      .replace("{{jsonld}}", ld)
      .replace("{{og:url}}", p.path ? `<meta property="og:url" content="${ORIGIN}${p.path}">` : "")
      .replace("{{asset:app.css}}", urls.css)
      .replace("{{asset:app.js}}", urls.app)
      .replace("{{asset:theme.js}}", urls.theme)
      .replace("{{asset:md-worker.js}}", urls.mdWorker)
      .replace("{{font:400}}", urls.fonts["400"]!);
    const left = html.match(/\{\{[^}]*\}\}/);
    if (left) throw new Error(`${p.out}: unresolved ${left[0]}`);
    await Bun.write(join(dist, p.out), html.replace(/\n{2,}/g, "\n"));
  }
}

/** sitemap.xml with the indexed pages; the server drops it when PUBLIC_URL is unset. */
async function sitemap() {
  const lastmod = new Date().toISOString().slice(0, 10);
  const urls = pages
    .filter((p) => p.path)
    .map((p) => `  <url><loc>${ORIGIN}${p.path}</loc><lastmod>${lastmod}</lastmod></url>`)
    .join("\n");
  await Bun.write(
    join(dist, "sitemap.xml"),
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`,
  );
}

async function precompress() {
  const walk = async (dir: string): Promise<string[]> =>
    (await Promise.all(
      (await readdir(dir, { withFileTypes: true })).map((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)])),
    )).flat();
  let n = 0;
  for (const f of await walk(dist)) {
    if (!/\.(html|css|js|svg|txt|xml|webmanifest)$/.test(f)) continue;
    const data = new Uint8Array(await Bun.file(f).arrayBuffer());
    await Bun.write(f + ".gz", Bun.gzipSync(data, { level: 9 }));
    await Bun.write(
      f + ".br",
      brotliCompressSync(data, { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: data.length } }),
    );
    n++;
  }
  return n;
}

const t0 = performance.now();
await cleanDist();
const [app, theme, mdWorker, style] = await Promise.all([
  bundle("main.ts", "app", true),
  bundle("theme.ts", "theme"),
  bundle("md-worker.ts", "md-worker"),
  css(),
]);
await renderPages({ css: style.url, app, theme, mdWorker, fonts: style.fonts });
await cp(join(src, "static"), dist, { recursive: true });
await sitemap();
const n = await precompress();

const gz = (u: string) => Bun.gzipSync(new Uint8Array(require("node:fs").readFileSync(join(dist, u)))).length;
log(`built in ${Math.round(performance.now() - t0)} ms, ${n} files precompressed`);
for (const [label, u] of [["js", app], ["theme", theme], ["md", mdWorker], ["css", style.url]] as const)
  log(`  ${label.padEnd(6)} ${u.padEnd(34)} ${(gz(u) / 1024).toFixed(1)} KB gz`);
const chunks = (await readdir(join(dist, "assets"))).filter((f) => /^chunk-[a-z0-9]+\.js$/.test(f));
const chunkGz = chunks.reduce((n, f) => n + gz(`assets/${f}`), 0);
log(`  chunks ${String(chunks.length).padEnd(34)} ${(chunkGz / 1024).toFixed(1)} KB gz (loaded on demand)`);
