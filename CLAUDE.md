# CLAUDE.md - retyc-paste

Zero-knowledge pastebin (PrivateBin alternative) by Retyc, single Go binary with the web UI embedded.
Module `github.com/retyc/retyc-paste`, licence AGPL-3.0. Public instance: **https://paste.retyc.com**.

## Map

- `docs/SPEC.md`: the contract (crypto format, API, storage, config). Change it first, code second.
- `internal/crypto` + `testdata/vectors.json`: v1 format. Go, `web/src/ts/crypto.ts` AND
  `js/client/src/crypto.ts` must decrypt every vector. Regenerate only on purpose: `go test ./internal/crypto -run TestVectors -update`.
- `internal/server/routes.go`: single route table → ServeMux + OpenAPI. After a route/type change run
  `make generate` and commit `api/openapi.json` with it (CI fails on drift).
- `internal/paste` (shared API/MCP logic), `internal/store/{local,s3}` (+ `storetest` conformance),
  `internal/ratelimit`, `internal/config` (flags > env `RETYC_PASTE_*` > YAML), `internal/mcptools`,
  `pkg/client` (zero-knowledge Go client), `cmd/retyc-paste` (serve, purge, mcp, create, get, openapi).
- `web/`: pages `src/pages`, partials `src/partials` (incl. global `ai-dialog`), TS `src/ts`
  (`webmcp.ts` = W3C WebMCP tools), build `scripts/build.ts` → `web/dist` (gitignored, embedded).
- `js/`: bun workspace of npm packages: `client` (`@retyc/paste`, zero-knowledge JS client, no deps).
  Released by tagging `js/vX.Y.Z` (`.github/workflows/release-js.yml`): npm trusted publishing (OIDC,
  no token), the only place the npm CLI is used (bun cannot do OIDC). Bump with `cd js && bun run bump
  X.Y.Z`; procedure in `docs/releasing-js-packages.md`.

## Rules

- **bun only, never Node / npm / npx** (`bunx` is fine).
- Website text **English only**, written in the HTML (crawlable), semantic, one `h1` per page.
  Feature `paste.retyc.com` in examples; `paste.example.com` only means "your self-hosted domain".
  Absolute URLs in static files use the `%%ORIGIN%%` placeholder (replaced with `PUBLIC_URL` at startup).
- Strict CSP: no inline script/style, never `innerHTML` with paste data. Alpine is the **CSP build**:
  attributes only take property/method names (`x-show="isReady"`, `@click="copy"`), no expressions.
- Browser UI, CLI and local MCP stay zero-knowledge; only the plaintext API and hosted `/mcp` encrypt
  server-side (documented trade-off). Never let a key reach the server or logs.
- Go: stdlib first, `log/slog`, errors wrapped with `%w`; `golangci-lint run` must be clean.
- Commits: gitmoji shortcode, English imperative, one logical change per commit, commit as you go.
  Stage explicit paths (never `git add -A`). Every commit must build.

## Checks

`make test lint generate` then `git diff --exit-code api/`. JS packages: `cd js && bun run check && bun test && bun run build`. S3 tests run against **RustFS** (not MinIO):
`docker compose --profile s3 up -d`, then `RETYC_PASTE_TEST_S3_ENDPOINT=http://127.0.0.1:9000
RETYC_PASTE_TEST_S3_ACCESS_KEY=rustfsadmin RETYC_PASTE_TEST_S3_SECRET_KEY=rustfsadmin go test ./internal/store/...`.
Local release dry run: `goreleaser release --snapshot --clean --skip=sign,sbom` (no cosign/syft here).
`make` lists all targets.

## Gotchas

- Stop a local server by PID (`ss -ltnp 'sport = :PORT'`), never `pkill -f retyc-paste`: it kills your shell.
- Playwright screenshots must go under `.playwright-mcp/` (gitignored); navigating to the same URL+hash
  does not reload the page.
- A bare `go build` embeds whatever is in `web/dist`: run `make build` (rebuilds the web) after front changes.
