# @retyc/paste

Zero-knowledge JavaScript/TypeScript client for [retyc-paste](https://github.com/retyc/retyc-paste),
the encrypted pastebin behind **https://paste.retyc.com**.

Text is compressed and encrypted (AES-256-GCM) **before** it leaves your process. The key only
lives in the fragment of the share URL (`#...`), which is never sent to the server: the server
stores ciphertext it cannot read.

- Zero dependencies, ESM only, TypeScript types included.
- Runs in browsers, Node.js >= 20.12, Bun and Deno (WebCrypto + `CompressionStream`).
- Same formats as the web UI, the Go client and the CLI (v1 and v2, see `docs/SPEC.md`).

## Install

```sh
bun add @retyc/paste
# or: npm install @retyc/paste
```

## Usage

```ts
import { Client } from "@retyc/paste";

const client = new Client(); // https://paste.retyc.com by default

// Create: encrypted locally, the returned URL carries the key after "#".
const paste = await client.create("Hello from @retyc/paste", {
  expiresIn: "1h",
  burnAfterReading: true,
  title: "hello.txt",
  language: "plaintext",
});
console.log(paste.url); // https://paste.retyc.com/p/<id>#<key>
console.log(paste.deleteToken); // keep it to delete the paste early

// Read: fetched and decrypted locally.
const read = await client.get(paste.url);
console.log(read.text, read.title, read.language);

// Delete with the token returned at creation.
await client.delete(paste.id, paste.deleteToken);
```

Self-hosted instance:

```ts
const client = new Client("https://paste.example.com", { timeoutMs: 10_000 });
```

### Password and burn after reading

```ts
import { PasswordRequiredError } from "@retyc/paste";

try {
  await client.get(url);
} catch (err) {
  if (err instanceof PasswordRequiredError) {
    // Reported from the metadata, before the read: a burn-after-reading paste is still there.
    await client.get(url, { password: "correct horse battery staple" });
  }
}
```

`client.meta(id)` never consumes a paste; `client.fetch(id)` (and therefore `client.get`) destroys
a burn-after-reading paste on the server.

## API

| | |
|---|---|
| `new Client(baseURL?, { fetch?, userAgent?, timeoutMs? })` | One server. Redirects are never followed. |
| `client.config()` | Server configuration: `maxSize`, `expirations`, `defaultExpiration`, ... |
| `client.create(text, { expiresIn?, burnAfterReading?, password?, title?, language? })` | `{ id, url, deleteToken, expiresAt }`. Text over the server's `maxSize` (UTF-8 bytes) is refused with `TooLargeError`. |
| `client.get(shareURL, { password? })` | `{ id, text, title?, language?, burnAfterReading, createdAt, expiresAt }`. Only for URLs of this client's server (`ForeignServerError` otherwise). |
| `client.meta(id)` | Public metadata, never consumes the paste. |
| `client.fetch(id)` + `decryptPaste(p, key, password?)` | Low-level read: raw encrypted document, then local decryption. |
| `client.delete(id, deleteToken)` | Deletes a paste. |
| `parseShareURL(url)`, `shareURL(base, id, key)`, `client.sameServer(su)` | Share URL helpers. |
| `encrypt`, `decryptContent`, `newKey`, `b64uEncode`, `b64uDecode`, ... | Crypto primitives (format v1/v2). |

Every method accepts an `AbortSignal` (`{ signal }`).

Errors: `ApiError` (`status`, `code`, `retryAfter` in seconds; `status` 0 for a network error),
`DecryptError` (wrong key or password, tampering), `CorruptError`, `PasswordRequiredError`,
`ForeignServerError`, `TooLargeError`, `InvalidShareURLError`. `isNotFound(err)` tells a missing,
expired or already burnt paste.

## License

[AGPL-3.0-only](https://github.com/retyc/retyc-paste/blob/master/LICENSE) - © Retyc / TripleStack SAS
