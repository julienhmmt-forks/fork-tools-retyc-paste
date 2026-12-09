# retyc-paste — Specification v1

Single source of truth shared by the backend, the frontend, the CLI and the MCP server.
Any change here is a protocol change: bump the version.

## 1. Principles

- Zero-knowledge by default: the browser, the CLI and the local MCP server (stdio) encrypt
  before upload. The key lives only in the URL fragment (`#...`), never sent to the server.
- Hybrid mode: the REST API (and the hosted MCP endpoint) may also accept plaintext and
  encrypt it server-side (`allow_server_encryption`, default `true`). The stored format is
  identical, so the browser decrypts both the same way. Server-side encrypted pastes are
  **not** zero-knowledge; the docs and the API response say so.
- No accounts, no file upload, text only.

## 2. Crypto format v1

Notation: `b64u` = base64url without padding (RFC 4648 §5).

| Item | Value |
|---|---|
| Paste key `K` | 32 random bytes, carried in the fragment as `b64u(K)` (43 chars) |
| `salt` | 16 random bytes, per paste |
| `iv` | 12 random bytes, per paste |
| Password KDF | `P = PBKDF2-HMAC-SHA256(password_utf8, salt, 600000 iterations, 32 bytes)` |
| `ikm` | `K` without password, `K ‖ P` with password |
| Encryption key | `EK = HKDF-SHA256(ikm, salt, info = "retyc-paste/v1/enc", 32 bytes)` |
| AAD | ASCII `retyc-paste:v1:<b>:<p>` where `<b>` = `1` if burn after reading else `0`, `<p>` = `1` if password else `0` |
| Plaintext | UTF-8 text compressed with raw DEFLATE (RFC 1951, no zlib/gzip header) |
| Cipher | AES-256-GCM, 16-byte tag appended to the ciphertext (WebCrypto / Go `Seal` layout) |

The AAD binds the `burn_after_reading` and `password` flags: a server that flips them makes
decryption fail. Clients must rebuild the AAD from the flags returned by the server.

Browser: `CompressionStream("deflate-raw")`, `crypto.subtle` (PBKDF2, HKDF, AES-GCM).
Go: `compress/flate`, `golang.org/x/crypto/{pbkdf2,hkdf}` or stdlib equivalents, `crypto/aes` + `crypto/cipher`.
JavaScript client (`js/client`): same WebCrypto + `CompressionStream` calls as the browser.

### Format v2: title and language

Version 2 is version 1 with an encrypted metadata header in front of the text, so the server
never learns a paste's title or language. Only these items change:

| Item | Value |
|---|---|
| AAD | ASCII `retyc-paste:v2:<b>:<p>` |
| Plaintext | raw DEFLATE of `UTF8(header) ‖ 0x0A ‖ UTF8(text)` |

`header` is a JSON object on one line (at most 4096 bytes, without the newline) with these
optional string members, at least one present:
- `title`: a title or file name, e.g. `main.go`. 1 to 256 bytes of UTF-8, no control
  character (U+0000–U+001F, U+007F–U+009F) nor bidirectional control (U+061C, U+200E,
  U+200F, U+202A–U+202E, U+2066–U+2069), which could make `report<U+202E>txt.exe` read as a `.txt`.
- `language`: the syntax of the text, `^[a-z0-9][a-z0-9+#._-]{0,31}$`, e.g. `go`, `python`,
  `diff`, `markdown`; `plaintext` asks for no highlighting. Readers that do not know a language
  show the text as is.

Writers produce v1 when there is neither title nor language, so v1-only readers keep reading
those pastes, and v2 otherwise; they reject invalid values. Readers split the plaintext at the
first `0x0A`; a header that is not a JSON object, or longer than 4096 bytes, makes the paste
corrupt. Members that are not strings or that fail the rules above are ignored, and so are
unknown members. The decompression cap applies to the whole plaintext. The version comes from
the server's `version` field and is bound by the AAD: a server that changes it makes
decryption fail.

Test vectors: `internal/crypto/testdata/vectors.json` (fixed K/salt/iv, with and without
password, burn on/off, v1 and v2). Every implementation must decrypt all of them. Compression output is
not byte-stable across implementations, so vectors are checked by **decrypting**, and each
implementation also round-trips its own encryption.

Share URL: `<base>/p/<id>#<b64u(K)>`. Clients that hold the key (browser, CLI, local MCP)
build it from **their own** base URL (`location.origin`, `--server`) and the returned `id`,
never by appending the key to a server-supplied URL.

## 3. Identifiers and tokens

- Paste id: 12 chars from `[0-9A-Za-z]` (crypto/rand, rejection sampling, ~71 bits).
- Delete token: 32 random bytes, `b64u`, returned once at creation. Stored as
  `SHA-256(token)` hex; compared in constant time.

## 4. REST API (`/api/v1`)

Bodies are JSON, except the raw text create below. Errors (always JSON):
`{"error": {"code": "<snake_case>", "message": "<text>"}}` with a proper HTTP status (400, 403,
404, 405, 413, 415, 429, 500, 503). 429 sets `Retry-After`.

Unsafe methods (`POST`, `DELETE`, and `/mcp`) are wrapped with Go's
`http.CrossOriginProtection`: a browser request flagged cross-site by `Sec-Fetch-Site` (or,
without it, an `Origin` that does not match `Host`) gets 403 `cross_origin`. Same-origin pages
and non-browser clients (curl, AI tools, server-to-server MCP connectors), which send neither
header, pass. This matters because a `text/plain` POST is a CORS "simple request".

### `GET /api/v1/config`
```json
{"version":"1.0.0","max_size":131072,"expirations":["5m","1h","1d","1w","1mo"],
 "default_expiration":"1d","allow_never":false,"allow_server_encryption":true}
```

### `POST /api/v1/pastes`
Client-encrypted body:
```json
{"version":1,"ciphertext":"<b64u>","iv":"<b64u>","salt":"<b64u>","password":false,
 "burn_after_reading":false,"expires_in":"1d"}
```
`version` is the crypto format of the ciphertext (§2), `1` or `2`; omitted = `1`. Another value
gets 400 `invalid_version`. The server stores it and returns it on reads.
Plaintext body (server-side encryption, only if enabled; detected by the `text` field):
```json
{"text":"hello","password":"optional","burn_after_reading":false,"expires_in":"1d",
 "title":"optional.go","language":"go"}
```
`title` and `language` are optional and follow the rules of §2 (400 `invalid_title`,
`invalid_language`); with either one the server encrypts in format v2.
`expires_in` must be one of the configured expirations (or `"never"` if allowed); omitted =
default. `max_size` applies to the decoded ciphertext (encrypted mode) or to the UTF-8 text
(plaintext mode). The official clients (web UI, WebMCP, Go client hence CLI and local MCP) also
hold the UTF-8 text to `max_size` before encrypting, so the limit does not depend on how well the
text compresses and every paste stays readable through the hosted decryption (capped at
`max_size`). 201 response:
```json
{"id":"AbC123xYz789","url":"https://host/p/AbC123xYz789","delete_token":"<b64u>",
 "expires_at":"2026-12-05T10:00:00Z","server_encrypted":false}
```
A plaintext creation with a password derives a key server-side (PBKDF2): at most
`mcp_max_concurrent` of them (together with the hosted MCP decryptions) run at once, the
others get 503 `busy`. This applies to the raw text body below and to the hosted `create_paste`.

`url` is built from `PUBLIC_URL` (required in production; without it the request `Host` is
used and a warning is logged at startup). With server-side encryption `url` includes `#<key>`
and `server_encrypted` is `true`.
`expires_at` is `null` for never.

Raw text body (`Content-Type: text/plain`, any `charset` parameter; server-side encryption,
403 `server_encryption_disabled` if off). A missing Content-Type and
`application/x-www-form-urlencoded` (curl's default for `--data-binary`) are treated the same:
the body is never form-decoded. The body is the text itself: valid UTF-8 (else 400
`invalid_text`), at most `max_size` bytes (413 `too_large`), not empty. Options:
- query `expires`: same values as `expires_in`;
- query `burn`: `1`/`true` (or `0`/`false`);
- header `X-Paste-Password`: optional password. A `password` query parameter is refused (400):
  query strings end up in proxy logs. Unknown query parameters are refused (400).
- headers `X-Paste-Title` (UTF-8) and `X-Paste-Language`: optional title and language, as in
  the JSON body. Headers, not query parameters, for the same reason.

If `Accept` ranks `application/json` above `text/plain`, the 201 response is the JSON above.
Otherwise (ties included, e.g. curl's `*/*`) it is `text/plain; charset=utf-8` whose body is
the share URL (with `#<key>`) followed by `\n`, with headers `X-Delete-Token` and
`X-Expires-At` (RFC 3339 UTC, or `never`). No `Location` header: the URL is useless without its
fragment, and a fragment in a header only leaks into logs.
```sh
curl --data-binary @notes.txt 'https://paste.retyc.com/api/v1/pastes?expires=1h&burn=1'
```

### `GET /api/v1/pastes/{id}`
```json
{"id":"...","version":2,"ciphertext":"<b64u>","iv":"<b64u>","salt":"<b64u>","password":false,
 "burn_after_reading":false,"created_at":"...","expires_at":"..."}
```
404 `not_found` if missing or expired (expired pastes are deleted lazily). If
`burn_after_reading` is true, the paste is deleted atomically by this read: only one reader
ever gets it. Responses carry `Cache-Control: no-store`. `HEAD` is not allowed (405): only
an explicit `GET` may consume a paste.

### `GET /api/v1/pastes/{id}/meta`
Never consumes the paste. Lets clients ask for user intent before burning it (link scanners
and previews must not burn pastes).
```json
{"id":"...","version":1,"password":false,"burn_after_reading":true,
 "created_at":"...","expires_at":"..."}
```
404 `not_found` as above. Rate-limited with the read bucket.

### `DELETE /api/v1/pastes/{id}`
Header `X-Delete-Token: <token>`. 204 on success, 404 if missing or token invalid (no oracle).

### Other endpoints
- `/mcp`: hosted MCP server (streamable HTTP), see §7.
- Front: `/`, `/p/{id}`, `/about`, `/docs` (API + MCP docs), static assets under `/assets/`.
  Root files: `/robots.txt`, `/llms.txt`, `/sitemap.xml` (only with `PUBLIC_URL`), icons and
  `/site.webmanifest`. Absolute URLs in pages (canonical, Open Graph, JSON-LD) and in the sitemap
  use `PUBLIC_URL`; without it they are root-relative.
- Health probes are **not** served on the public listener, see "Private listener" below.
- Paste pages are never indexed: `/p/{id}` responses (404 included) carry
  `X-Robots-Tag: noindex, nofollow, noarchive` (plus the same `<meta name="robots">`), and
  `robots.txt` does not disallow `/p/`, so crawlers can fetch the page and see that rule.

### Private listener (`METRICS_LISTEN`)
A second HTTP listener for operations, never meant to be exposed publicly (bind it to a pod
or loopback address, do not route it through the reverse proxy). Disabled with `off`.
- `GET /healthz`: liveness, `200 {"status":"ok"}` while the process serves.
- `GET /readyz`: readiness, `200 {"status":"ok"}` when storage answers a ping (result cached
  2s, one ping in flight); `503` with `unavailable` when it does not, or `draining` once a
  shutdown signal was received, so load balancers stop routing to the instance during the
  graceful shutdown.
- `GET /metrics`: Prometheus metrics (text exposition format), see "Metrics" below.
No access log, no rate limit, not in the OpenAPI document. It stops after the public listener
on shutdown.

### Metrics
Labels only carry bounded, aggregate values: never a paste id, a client address, a
User-Agent, a key, a password or a delete token.
- Go runtime (`go_*`) and process (`process_*`) collectors.
- `retyc_paste_build_info{version,goversion,storage}`: always 1.
- `retyc_paste_http_requests_total{route,method,code}`, `retyc_paste_http_request_duration_seconds{route,method}`
  (histogram), `retyc_paste_http_requests_in_flight`: public listener only. `route` is the matched
  route pattern (`/api/v1/pastes/{id}`, `/p/{id}`, `/assets/`, `/`…) or `unmatched`; `method` is a
  standard method or `other`.
- `retyc_paste_pastes_created_total{encryption,expires,burn}`: `encryption` is `client` or
  `server`, `expires` a configured expiration label (or `never`). Whether a paste has a password
  is deliberately not exposed.
- `retyc_paste_paste_size_bytes`: histogram of the stored ciphertext size, buckets up to `max_size`.
- `retyc_paste_pastes_read_total{result}`: content reads (`GET /api/v1/pastes/{id}`, hosted
  `get_paste`; metadata reads are not counted), `result` is `ok`, `burned`, `not_found`,
  `rejected` (wrong password on server-side decryption) or `error`.
- `retyc_paste_pastes_deleted_total{reason}`: `token`, `burn`, `expired` (lazily on access) or `purge`.
- `retyc_paste_decrypt_failures_total{reason}`: failed server-side decryptions, by error code
  (`decryption_failed`, `password_required`, `too_large`, `corrupt_paste`).
- `retyc_paste_purge_runs_total{result}` (`ok`, `error`), `retyc_paste_purge_duration_seconds`,
  `retyc_paste_purge_last_success_timestamp_seconds` (alert when it gets older than a few
  `purge_interval`s).
- `retyc_paste_store_operation_duration_seconds{op,result}`: histogram of storage calls, `op` is
  `create`, `get`, `take`, `delete`, `purge` or `ping`, `result` is `ok`, `not_found`, `exists`,
  `canceled` or `error`. The backend is the `storage` label of `build_info`.
- `retyc_paste_ratelimit_rejected_total{limiter}` (`create`, `create_global`, `read`, `mcp`) and
  `retyc_paste_ratelimit_tracked_clients{limiter}` (clients held in memory, read at scrape time).
- `retyc_paste_mcp_tool_calls_total{tool,result}` and `retyc_paste_mcp_tool_call_duration_seconds{tool}`:
  hosted `/mcp` only, `result` is `ok`, a stable error code (`rate_limited`, `busy`, `not_found`,
  `decryption_failed`…) or `internal`.

## 5. Storage

```go
type Paste struct {
    ID              string     `json:"id"`
    Version         int        `json:"version"`
    Ciphertext      []byte     `json:"ciphertext"`
    IV              []byte     `json:"iv"`
    Salt            []byte     `json:"salt"`
    Password        bool       `json:"password"`
    BurnAfterRead   bool       `json:"burn_after_reading"`
    CreatedAt       time.Time  `json:"created_at"`
    ExpiresAt       *time.Time `json:"expires_at,omitempty"`
    DeleteTokenHash string     `json:"delete_token_hash"`
    Rev             string     `json:"-"` // stored version (S3 ETag), set by Get
}

type Store interface {
    Create(ctx context.Context, p *Paste) error            // ErrExists if id taken
    Get(ctx context.Context, id string) (*Paste, error)    // ErrNotFound
    Take(ctx context.Context, id string, seen *Paste) (*Paste, error)
                                                           // atomic get+delete (burn); seen: the
                                                           // paste from Get, saves a re-read
    Delete(ctx context.Context, id string) error           // ErrNotFound
    Purge(ctx context.Context, now time.Time) (int, error) // remove expired, return count
    Ping(ctx context.Context) error
}
```

- `local`: one file per paste in a directory sharded by the first 2 id chars. `Create`
  writes the file in place, opened with `O_EXCL` (never overwrites, even across processes),
  then fsyncs it and its directory: no temp file, rename or hard link (some FUSE or network
  filesystems refuse hard links). The id is random and only returned once `Create` is done,
  so nobody can read a paste being written. Each file starts with a one-line header
  `#expires=<RFC3339 UTC>` or `#expires=never`, then the JSON, so `Purge` reads only the
  header. `Take` opens the file, claims it by renaming it to a unique tombstone (rename is
  atomic: only one caller wins), refreshes the tombstone mtime, then reads from the open
  descriptor. `Purge` removes leftovers of a crash older than 1h: tombstones, temp files of
  older versions, and pastes whose header is unreadable (a crash during `Create`; a crash
  after a complete `never` header leaves a file nobody can reach, removed only by hand).
- `s3`: any S3-compatible endpoint (AWS, RustFS, Garage, Ceph, Scaleway, OVH...). Object
  `pastes/<id>.json`, plus an empty index object `expiry/<YYYYMMDDHH>/<id>` written
  concurrently with the paste (the paste is deleted again if the index write fails), so
  `Purge` only lists past hour buckets and never misses a paste. `Take` writes a claim object
  with `If-None-Match: *` (one winner), reading the paste meanwhile unless the caller passes
  the one it got from `Get`, then deletes the paste with `If-Match: <etag>`, detached from
  the request context and retried; the paste is returned only once deleted. `Purge` deletes
  the paste behind a claim older than 1h, so a claimed paste never becomes readable again.
  Providers that ignore conditional requests degrade to best effort. Recommend an S3 lifecycle rule as a safety net.

## 6. Limits, expiration, purge

- Rate limiting: token bucket per client IP, separate buckets for create and read,
  configurable rate and burst; IPv6 grouped by /64. An IPv6 client must also pass a bucket
  shared by its whole /48, 8 times the per-client rate and burst, checked first: a site that
  rotates through its networks is refused without getting a new bucket each time. Client IP
  from `X-Forwarded-For` / `X-Real-IP` only when the peer is in `trusted_proxies` (CIDR list);
  `X-Forwarded-For` wins when both are present, so the proxy must set (or append to) it and
  never pass the client's own value through. Idle buckets evicted. The request log carries no
  address, except at `LOG_LEVEL=debug`: `client` (the address limits apply to) and `peer`.
- Creations (REST and hosted MCP) also draw from one bucket shared by all clients,
  `rate_create_global` (default `1000/h`, burst = the whole window, `0` disables), checked after
  the client's own bucket: it caps how fast the storage can grow whatever the number of
  addresses used. Refused with the same 429 `rate_limited`.
- Expired pastes are never served (checked on read) and removed by a background purge every
  `purge_interval` (default 10m, `0` disables) and by `retyc-paste purge` (for cron/systemd timers).

## 7. MCP

- Hosted: `/mcp` (streamable HTTP, stateless, JSON responses, no authentication), enabled by
  config. Meant to be added as a remote/custom connector by URL (`<PUBLIC_URL>/mcp`). Tools:
  `create_paste` (server-side encryption: requires `allow_server_encryption`), `get_paste`
  (takes a full share URL; the server decrypts, so the key reaches the server: documented),
  `request_secret_link` (builds a preset link, §10, for someone to send the user a secret).
  Rate-limited like the API. Only `POST` is served (`GET` 405: no server-initiated stream), no
  CORS (connectors call it from their servers), cross-site browser requests 403 (§4).
- The initialize result carries `instructions`; tools carry annotations (`create_paste`:
  not read-only, not destructive, open world; `get_paste`: destructive, since it consumes
  burn-after-reading pastes; `request_secret_link`: read-only, idempotent, closed world).
  The `create_paste` text result starts with the share URL; the hosted server lists its actual
  expirations in the tool description.
- `request_secret_link` (`expires_in`, `burn_after_reading`, `require_password`, all optional)
  returns `<base>/?expires=…&burn=1&password=1` with only the options set, and a text result
  starting with that URL. It stores nothing and sees no secret: the sender encrypts in the
  browser, so it is zero-knowledge in both modes. It never takes a password, only
  `require_password`. `expires_in` must be an allowed value (`never` only when allowed), else
  a tool error lists them; the local server reads them from `GET /api/v1/config`.
- `create_paste` also takes optional `title` and `language` (§2); `get_paste` returns them in
  its structured output (`title`, `language`, omitted when absent), the text stays the text content.
- Local: `retyc-paste mcp --server https://paste.retyc.com` (stdio). Same tools, but crypto
  runs locally: zero-knowledge. Uses `pkg/client`.
- SDK: `github.com/modelcontextprotocol/go-sdk`.

## 8. Configuration

Flags > env (`RETYC_PASTE_*`) > optional YAML file (`--config`). Keys (env form):
`LISTEN` (`:8080`), `METRICS_LISTEN` (`127.0.0.1:9090`, `off` disables probes and metrics; the container image sets `:9090`), `PUBLIC_URL`, `STORAGE` (`local`|`s3`), `DATA_DIR` (`./data`),
`S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`, `S3_PREFIX`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`,
`S3_USE_PATH_STYLE`, `S3_INSECURE`, `MAX_SIZE` (128 KiB), `EXPIRATIONS`, `DEFAULT_EXPIRATION`,
`ALLOW_NEVER`, `ALLOW_SERVER_ENCRYPTION`, `RATE_CREATE` (`2/m`: one paste every 30 s), `RATE_CREATE_BURST` (`2`), `RATE_CREATE_GLOBAL` (`1000/h`),
`RATE_READ` (`120/m`), `RATE_READ_BURST`, `RATE_MCP` (`10/m`), `RATE_MCP_BURST`,
`TRUSTED_PROXIES`, `PURGE_INTERVAL`, `MCP_ENABLED`, `MCP_MAX_CONCURRENT` (`4`),
`WEBMCP_ORIGIN_TRIAL`, `CSP`, `HEAD_HTML_FILE`, `LOG_LEVEL`, `LOG_FORMAT` (`text`|`json`). `PUBLIC_URL` is an origin (no path).
`WEBMCP_ORIGIN_TRIAL` is a comma-separated list of browser Origin Trial tokens (base64), each
sent as an `Origin-Trial` response header on HTML pages, to enable WebMCP (§10) in browsers
that gate it behind a trial.
`CSP` replaces the whole `Content-Security-Policy` header sent on every response (default:
`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self';
connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`). It must not be empty nor contain control characters.
`HEAD_HTML_FILE` is the path of a file (UTF-8, at most 64 KiB; e.g. a mounted ConfigMap or
volume) whose content is read once at startup and added as is (trusted operator input, not
escaped nor validated) before `</head>` of every HTML page (paste page included); empty disables
it and an unreadable file fails the startup. It may hold several tags, e.g. `<script defer src="…" data-…></script>`. `CSP` still applies: inline
scripts and styles are refused by the default policy, and the origin of an external script must
be allowed in `CSP`. Such a script runs in the page and can read the key in the URL fragment and
the decrypted text: only point it at an origin you trust.
`S3_SECRET_KEY` is read from env or YAML only, never from a flag.

## 9. Binary

`retyc-paste` subcommands: `serve`, `purge`, `mcp`, `create` (read stdin, print URL;
`--title`, `--language`), `get <url>`, `version`. Stdlib only for CLI parsing (`flag`), `log/slog` for logs.

## 10. Frontend

bun only (never Node/npm), Tailwind v4, Alpine.js CSP build, DM Sans, lucide icons; look and
tokens taken from `~/dev/RETYC/retyc-website`. Built into `web/dist`, embedded with
`go:embed` (package `web`, `web.Dist`). Strict CSP (no inline script/style, no eval).
Footer and about page link to https://retyc.com/ (backlinks, no `nofollow`).

Preset links: the home page reads creation options from its query string, so a link like
`https://paste.retyc.com/?expires=1h&burn=1&password=1` asks someone to send a secret with
chosen settings. `expires` must be one of the instance's choices (`GET /api/v1/config`,
`never` only when allowed); `burn` and `password` take `1`, `true`, `0` or `false` (case
insensitive). `password=1` only makes a password mandatory before creating: the password
itself is never read from the URL (query strings end up in server logs and browser history).
Any other `password` value is ignored with a warning and removed from the history entry.
Invalid values and unknown parameters are ignored silently: the form keeps its defaults. The
user can still change every option; "New paste" restores the preset burn setting.

Syntax highlighting: the creation form has an optional title (file name) and a language
picker ("Auto" stores no language). The viewer picks the language from the paste, else from
the title's extension, else by automatic detection on a sample of the text (only accepted
above a relevance threshold). highlight.js runs in the page, its grammars loaded on demand
(separate chunks), and its token tree is turned into DOM nodes (`textContent` only, never
HTML). A "Highlight" toggle shows the plain text with the same line numbers. Texts over 512 KiB
are not highlighted. `diff` colours added and removed lines. The title becomes the page
heading and the download file name (sanitized). `.txt` is appended unless the title ends with
the extension of an offered language, other than `.html`, `.htm`, `.xhtml`, `.svg` and `.js`
which run when opened: `main.go` stays, `run.bat` downloads as `run.bat.txt`.
Markdown (`language` `markdown`, or a `.md` title) gets a "Preview" view built from marked's
lexer tokens into an allowlist of elements: raw HTML is shown as text, links keep only
`http`, `https` and `mailto` URLs (opened with `rel="noopener noreferrer nofollow"`), images
become links (the CSP blocks remote images anyway). The lexer runs in a Web Worker (a
separate same-origin script): it is stopped after 3 seconds, since some crafted inputs take
marked much longer, and the source is shown instead. Texts over 512 KiB get no preview.
The creation form has a "Preview" toggle (from the `sm` breakpoint up: phones keep the plain
editor) that shows the text, before it is encrypted, as the
viewer will: same language choice (picked language, else the title's, else detection), same
highlighting and Markdown rendering. It stays in the browser, is read only ("Edit" returns to
the editor) and follows title and language changes; the paste can be created from it.

WebMCP ([W3C WebML CG draft](https://webmachinelearning.github.io/webmcp/)): when
`document.modelContext` exists, every page registers `create_paste` (`text`, `expires_in`,
`burn_after_reading`, `password`, `title`, `language`; encrypts in the page with format v1
or v2 and returns `url`,
`expires_at`, `delete_token`, `zero_knowledge: true`) and, on `/p/{id}#key`,
`read_current_paste` (`password`; returns the decrypted text, `title` and `language`, capped at 256 KiB). The tools
never consume a burn-after-reading paste: the user must click Reveal. Errors are returned in
the result (`error` / `status`), not as rejections. Tools are unregistered on `pagehide`.
