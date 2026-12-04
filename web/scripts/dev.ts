// Dev loop: rebuild on change and serve web/dist on :5173, proxying /api and /mcp to the Go backend.
import { watch } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const backend = process.env.BACKEND ?? "http://localhost:8080";
const port = Number(process.env.PORT ?? 5173);

let building = false;
let again = false;
async function build() {
  if (building) return void (again = true);
  building = true;
  await Bun.spawn(["bun", "run", join(root, "scripts/build.ts")], { stdout: "inherit", stderr: "inherit" }).exited;
  building = false;
  if (again) {
    again = false;
    void build();
  }
}
await build();
let timer: ReturnType<typeof setTimeout>;
for (const dir of ["src", "scripts"])
  watch(join(root, dir), { recursive: true }, () => {
    clearTimeout(timer);
    timer = setTimeout(build, 150);
  });

const pageFor = (p: string) =>
  p === "/" ? "index.html" : p.startsWith("/p/") ? "paste.html" : /^\/(about|docs)\/?$/.test(p) ? p.replace(/\//g, "") + ".html" : null;

Bun.serve({
  port,
  async fetch(req) {
    const url = new URL(req.url);
    if (/^\/(api|mcp|healthz|readyz)/.test(url.pathname)) return fetch(backend + url.pathname + url.search, req);
    const file = pageFor(url.pathname) ?? url.pathname.slice(1);
    const f = Bun.file(join(root, "dist", file));
    if (!file.includes("..") && (await f.exists())) return new Response(f);
    return new Response(Bun.file(join(root, "dist/404.html")), { status: 404 });
  },
});
console.log(`dev server http://localhost:${port} (api -> ${backend})`);
