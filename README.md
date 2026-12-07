<p align="center"><img width="200" src=".media/Retyc_Logo_Blue.png" alt="Retyc logo" /></p>

<p align="center">
  <a href="https://github.com/retyc/retyc-paste/actions/workflows/ci.yml"><img src="https://github.com/retyc/retyc-paste/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/retyc/retyc-paste/releases/latest"><img src="https://img.shields.io/github/v/release/retyc/retyc-paste" alt="Release" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/go-1.27-00ADD8.svg" alt="Go 1.27" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0" /></a>
</p>

# Retyc Paste

> A modern, self-hosted alternative to Pastebin: a single static Go binary, end-to-end encrypted in the browser, with
> burn-after-reading, optional password and automatic expiry. No accounts, no tracking, text only. Public instance:
> **[paste.retyc.com](https://paste.retyc.com)**.

---

## What is Retyc?

[Retyc](https://retyc.com) is a European sovereign file storage platform with end-to-end post-quantum encryption. Data
stays in Europe, GDPR-compliant by design.

`retyc-paste` is its little sibling for text: share a snippet, a log or a secret as a short-lived, encrypted link.
Need to share files rather than text? Use [Retyc](https://retyc.com).

---

## Use it with your AI

Use the public instance at [https://paste.retyc.com](https://paste.retyc.com): nothing to install.
Add its MCP endpoint as a custom connector (remote MCP, no sign-in) in Claude, ChatGPT, Cursor or
VS Code, then ask your assistant to "put this in a paste and give me the link":

```
https://paste.retyc.com/mcp
```

```sh
# Claude Code
claude mcp add --transport http retyc-paste https://paste.retyc.com/mcp

# Any terminal: prints the share link
curl --data-binary @notes.txt https://paste.retyc.com/api/v1/pastes
```

Step-by-step setup for each assistant: [paste.retyc.com/docs](https://paste.retyc.com/docs#ai).
With these two paths the server encrypts the text (stored encrypted, but not zero-knowledge);
the browser, the CLI and the local MCP server encrypt end to end.

Or [self-host it](#quick-start): every instance serves the same `/mcp` endpoint, API and docs on
its own domain.

---

## Features

- Zero-knowledge by default: the key lives in the URL fragment and never reaches the server.
- AES-256-GCM, optional password (PBKDF2 + HKDF), compressed before encryption.
- Burn after reading (atomic: only one reader ever gets the paste) and expiration.
- QR code of the share link, generated in the browser (the key never leaves it), to hand a paste to a phone.
- Optional title and language, encrypted with the text: syntax highlighting (detected
  when not given), coloured diffs and a Markdown preview, all rendered in the browser.
- Preview before publishing: see the paste as its readers will, before it is encrypted and sent.
- Local filesystem or any S3-compatible storage (AWS, RustFS, Garage, Ceph, Scaleway, OVH...).
- REST API, CLI (`create`, `get`), MCP server (hosted or local over stdio) and a zero-knowledge
  JavaScript client ([`@retyc/paste`](js/client)).
- Per-IP rate limiting, strict CSP, single binary with embedded frontend.
- Signed releases with SBOMs and build provenance.

---

## Quick start

### Docker

```sh
docker run -d --name retyc-paste -p 8080:8080 -v paste-data:/data \
  -e RETYC_PASTE_PUBLIC_URL=http://localhost:8080 \
  ghcr.io/retyc/retyc-paste:latest
```

or `docker compose up -d` using [`compose.yml`](compose.yml) (add `--profile s3` for a RustFS backend).
Image tags: `latest` (last stable release), `X.Y` and `X.Y.Z`, and `master` / `sha-<commit>`
(built from the main branch, unreleased).
The image is distroless and has no shell, so there is no built-in `HEALTHCHECK`: probe
`GET /healthz` or `GET /readyz` on the private port `9090` from your orchestrator (see
[Health probes and metrics](#health-probes-and-metrics)); do not publish that port.

### Debian / Ubuntu / Fedora

Download the `.deb` or `.rpm` from the [releases page](https://github.com/retyc/retyc-paste/releases):

```sh
sudo dpkg -i retyc-paste_*_linux_amd64.deb     # or: sudo rpm -i retyc-paste_*.rpm
sudoedit /etc/retyc-paste/retyc-paste.env
sudo systemctl enable --now retyc-paste
```

The package installs a hardened systemd unit and a `retyc-paste` system user. An optional
`retyc-paste-purge.timer` (disabled by default) is provided for external purge setups.

### Binary

Linux, FreeBSD, OpenBSD and NetBSD on amd64 and arm64 are published as tarballs:

```sh
tar xzf retyc-paste_<version>_linux_amd64.tar.gz
./retyc-paste serve
```

---

## Configuration

Precedence: flags > environment (`RETYC_PASTE_*`) > optional YAML file (`--config`).

| Variable | Default | Description |
|---|---|---|
| `RETYC_PASTE_LISTEN` | `:8080` | Listen address |
| `RETYC_PASTE_METRICS_LISTEN` | `127.0.0.1:9090` | Private listen address of the health probes and Prometheus metrics (the container image sets `:9090`); never expose it. `off` disables |
| `RETYC_PASTE_PUBLIC_URL` | derived from requests | Public origin used in links, canonical URLs and the sitemap (no path). **Set it in production.** |
| `RETYC_PASTE_STORAGE` | `local` | `local` or `s3` |
| `RETYC_PASTE_DATA_DIR` | `./data` | Data directory (local storage) |
| `RETYC_PASTE_S3_ENDPOINT` | | S3 endpoint (`host[:port]` or URL, https by default) |
| `RETYC_PASTE_S3_REGION` | | S3 region |
| `RETYC_PASTE_S3_BUCKET` | | S3 bucket |
| `RETYC_PASTE_S3_PREFIX` | | Key prefix inside the bucket |
| `RETYC_PASTE_S3_ACCESS_KEY` | | S3 access key (empty: AWS env vars, then IAM) |
| `RETYC_PASTE_S3_SECRET_KEY` | | S3 secret key (env or YAML only, no flag) |
| `RETYC_PASTE_S3_USE_PATH_STYLE` | `false` | Path-style addressing (RustFS, Garage, Ceph) |
| `RETYC_PASTE_S3_INSECURE` | `false` | Skip S3 TLS certificate verification (logs a warning) |
| `RETYC_PASTE_MAX_SIZE` | `128KiB` | Maximum paste size (bytes, `KiB`/`MiB` suffix) |
| `RETYC_PASTE_EXPIRATIONS` | `5m,1h,1d,1w,1mo` | Allowed expirations (`s`, `m`, `h`, `d`, `w`, `mo`, `y`) |
| `RETYC_PASTE_DEFAULT_EXPIRATION` | `1d` | Default expiration |
| `RETYC_PASTE_ALLOW_NEVER` | `false` | Allow pastes that never expire |
| `RETYC_PASTE_ALLOW_SERVER_ENCRYPTION` | `true` | Accept plaintext and encrypt server-side (API/MCP) |
| `RETYC_PASTE_RATE_CREATE` | `2/m` | Create (and delete) rate per client IP (one every 30 s), `0` disables |
| `RETYC_PASTE_RATE_CREATE_BURST` | `2` | Create burst |
| `RETYC_PASTE_RATE_CREATE_GLOBAL` | `1000/h` | Create rate of all clients together: caps storage growth (about 128 MiB/h at the default size), `0` disables |
| `RETYC_PASTE_RATE_READ` | `120/m` | Read rate per client IP, `0` disables |
| `RETYC_PASTE_RATE_READ_BURST` | `30` | Read burst |
| `RETYC_PASTE_RATE_MCP` | `10/m` | Hosted MCP `get_paste` rate per client IP (server-side decryption) |
| `RETYC_PASTE_RATE_MCP_BURST` | `5` | Hosted MCP `get_paste` burst |
| `RETYC_PASTE_MCP_ENABLED` | `true` | Serve the hosted `/mcp` endpoint |
| `RETYC_PASTE_MCP_MAX_CONCURRENT` | `4` | Concurrent hosted decryptions and password-protected server-side encryptions (extra calls fail fast with `busy`) |
| `RETYC_PASTE_TRUSTED_PROXIES` | | CIDR list allowed to set `X-Forwarded-For` / `X-Real-IP` |
| `RETYC_PASTE_PURGE_INTERVAL` | `10m` | Background purge interval (`0` disables) |
| `RETYC_PASTE_WEBMCP_ORIGIN_TRIAL` | | Comma-separated [Origin Trial](https://developer.chrome.com/docs/web-platform/origin-trials) tokens for WebMCP, sent as `Origin-Trial` headers on HTML pages |
| `RETYC_PASTE_CSP` | strict same-origin policy | Full `Content-Security-Policy` header sent on every response. Every origin added can read decrypted pastes and keys: keep the default unless you trust it. |
| `RETYC_PASTE_HEAD_HTML_FILE` | | Path of a file (e.g. a mounted volume or ConfigMap) whose content is added as is to the `<head>` of every HTML page: one or several `<script defer src="…"></script>` tags. Read once at startup. `RETYC_PASTE_CSP` still applies: inline scripts are refused by the default policy, and external origins must be allowed there. A script added this way runs in the page and can read keys and decrypted pastes: only use an origin you trust. |
| `RETYC_PASTE_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. `debug` adds the `client` (rate-limited address) and `peer` addresses to the request log, to check the reverse proxy setup; they are never logged otherwise |
| `RETYC_PASTE_LOG_FORMAT` | `text` | `text` or `json` |

Subcommands: `serve`, `purge`, `mcp`, `create` (reads stdin, prints the URL), `get <url>`,
`openapi` (prints the OpenAPI document), `version`. The API is described by
[`api/openapi.json`](api/openapi.json), also served at `/api/v1/openapi.json`.
Behind a reverse proxy, set `RETYC_PASTE_TRUSTED_PROXIES` so rate limiting sees real client IPs.
The proxy must set `X-Forwarded-For` itself (nginx: `proxy_set_header X-Forwarded-For
$proxy_add_x_forwarded_for;`): it takes precedence over `X-Real-IP`, so a proxy that only sets
`X-Real-IP` and passes the client's own `X-Forwarded-For` through lets clients choose their address.
Limits are per IPv4 address or IPv6 /64; an IPv6 /48 as a whole gets 8 times the per-client budget.

### Health probes and metrics

Probes and metrics are served on a second, private listener (`RETYC_PASTE_METRICS_LISTEN`,
default `127.0.0.1:9090`, `:9090` in the container image), never on the public one: keep that port out
of your reverse proxy and ingress.

- `GET /healthz`: liveness, `200` while the process serves.
- `GET /readyz`: readiness, `200` when the storage answers, `503` otherwise or once shutdown
  has started (so the instance leaves the load balancer during the graceful shutdown).

```yaml
# Kubernetes
ports:
  - { name: http, containerPort: 8080 }
  - { name: metrics, containerPort: 9090 }
livenessProbe:  { httpGet: { path: /healthz, port: metrics } }
readinessProbe: { httpGet: { path: /readyz, port: metrics } }
```

- `GET /metrics`: Prometheus metrics, Go runtime and process metrics plus the application ones
  (all prefixed `retyc_paste_`, listed in [`docs/SPEC.md`](docs/SPEC.md#metrics)). No label ever
  carries a paste id or a client address.

```yaml
# Prometheus
scrape_configs:
  - job_name: retyc-paste
    static_configs: [{ targets: ["retyc-paste:9090"] }]
```

---

## API

Full details in [`docs/SPEC.md`](docs/SPEC.md); every instance serves its OpenAPI document at
`/api/v1/openapi.json`. Simplest, raw text (server-side encryption, prints the share link):

```sh
curl --data-binary @notes.txt 'https://paste.retyc.com/api/v1/pastes?expires=1h&burn=1'
# password: -H 'X-Paste-Password: secret' (never in the URL); JSON answer: -H 'Accept: application/json'
# title and highlighting: -H 'X-Paste-Title: fix.patch' -H 'X-Paste-Language: diff'
```

JSON body (server-side encryption mode):

```sh
curl -s -X POST https://paste.retyc.com/api/v1/pastes \
  -H 'Content-Type: application/json' \
  -d '{"text":"hello","expires_in":"1h","burn_after_reading":false}'
# {"id":"AbC123xYz789","url":"https://paste.retyc.com/p/AbC123xYz789#<key>","delete_token":"...","server_encrypted":true,...}

curl -s https://paste.retyc.com/api/v1/pastes/AbC123xYz789          # returns ciphertext
curl -s -X DELETE -H 'X-Delete-Token: <token>' https://paste.retyc.com/api/v1/pastes/AbC123xYz789
curl -s https://paste.retyc.com/api/v1/config                       # limits and capabilities
```

For zero-knowledge from the command line, use the CLI (encrypts locally):

```sh
echo "secret" | retyc-paste create --server https://paste.retyc.com
retyc-paste create --server https://paste.retyc.com --title main.go main.go
retyc-paste get 'https://paste.retyc.com/p/AbC123xYz789#<key>'
```

From JavaScript or TypeScript (browsers, Node >= 20.12, Bun, Deno), the
[`@retyc/paste`](js/client) package encrypts locally too:

```ts
import { Client } from "@retyc/paste";

const paste = new Client("https://paste.retyc.com");
const { url } = await paste.create("secret", { expiresIn: "1h", burnAfterReading: true });
const { text } = await paste.get(url);
```

---

## MCP

Two modes, same tools (`create_paste`, `get_paste`, `request_secret_link`):

- Hosted: `https://paste.retyc.com/mcp` (streamable HTTP, no authentication, on by default,
  `RETYC_PASTE_MCP_ENABLED=false` to turn it off). The server encrypts and decrypts, so the key
  reaches the server.
- Local (zero-knowledge): `retyc-paste mcp --server https://paste.retyc.com` over stdio;
  crypto runs on your machine.

In the browser (zero-knowledge, experimental): with [WebMCP](https://webmachinelearning.github.io/webmcp/)
(Chrome/Edge origin trial, or `chrome://flags/#enable-webmcp-testing`), every page registers
`create_paste` and, on a paste page, `read_current_paste` for the browser's built-in agent.
Crypto runs in the page; burn-after-reading pastes are only revealed after the user clicks
Reveal. Operators enable the origin trial with `RETYC_PASTE_WEBMCP_ORIGIN_TRIAL`.

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "retyc-paste": {
      "command": "retyc-paste",
      "args": ["mcp", "--server", "https://paste.retyc.com"]
    }
  }
}
```

Claude Code:

```sh
claude mcp add retyc-paste -- retyc-paste mcp --server https://paste.retyc.com
# or hosted:
claude mcp add --transport http retyc-paste https://paste.retyc.com/mcp
```

---

## Security model

- Default (browser, CLI, local MCP): zero-knowledge. A random 256-bit key is generated on the
  client and kept in the URL fragment, which browsers never send. The server only stores
  ciphertext, IV and salt. With a password, the key material also includes a PBKDF2-derived
  secret. The burn and password flags are bound to the ciphertext as AAD.
- Server-side encryption mode (API plaintext `text` field, hosted MCP): the server sees the
  plaintext once, encrypts it, and returns the key in the URL. This is not zero-knowledge;
  disable it with `RETYC_PASTE_ALLOW_SERVER_ENCRYPTION=false` if you do not want it.
- Share links are bearer secrets: anyone holding the full URL can read the paste.
- Set `RETYC_PASTE_PUBLIC_URL` in production: it is the base of the links returned by the API.
- Behind a reverse proxy, set `RETYC_PASTE_TRUSTED_PROXIES` (the deb/rpm env file trusts
  loopback), otherwise every client shares the same rate-limit bucket.
- S3: burn-after-reading is exactly-once on providers that honour conditional requests
  (AWS S3, RustFS, Cloudflare R2, recent Garage and Ceph RGW). Add a bucket lifecycle rule as a
  safety net, expiring objects under `<prefix>expiry/` and `<prefix>claims/` after a day and
  under `<prefix>pastes/` after your longest expiration.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

---

## Verifying releases

Checksums are signed with cosign (keyless, GitHub OIDC), images are signed, and archives
carry SBOMs and build provenance attestations.

```sh
# Checksums
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/retyc/retyc-paste/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum -c checksums.txt --ignore-missing

# Container image
cosign verify ghcr.io/retyc/retyc-paste:<version> \
  --certificate-identity-regexp 'https://github.com/retyc/retyc-paste/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Build provenance
gh attestation verify retyc-paste_<version>_linux_amd64.tar.gz --repo retyc/retyc-paste
```

---

## Development

Requirements: Go 1.27+, [bun](https://bun.sh) (never Node/npm), golangci-lint 2.x.

```sh
make help          # list targets
make build         # bun web build + static Go binary in ./bin
make test          # go test -race + bun test
make lint
make docker-build  # from-source image (Dockerfile.dev)
make snapshot      # local goreleaser snapshot
```

JS packages (`js/`): `cd js && bun install && bun run check && bun test && bun run build`;
releases: [docs/releasing-js-packages.md](docs/releasing-js-packages.md).

See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

[AGPL-3.0-only](LICENSE) - © Retyc / TripleStack SAS

If you run a modified version as a network service, you must offer its source to your users.

The AGPL covers the code, not the Retyc brand. The Retyc name and logo, including the images that carry them
(`.media/Retyc_Logo_Blue.png`, and in `web/src/static/`: `logo.png`, `favicon.svg`, `favicon.ico`, `apple-touch-icon.png`,
`icon-*.png`, `og.png`), are not open source: all rights reserved. If you publish a fork or run a rebranded instance,
replace them with your own.
