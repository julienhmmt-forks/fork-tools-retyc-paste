# Security policy

## Supported versions

Only the latest released version receives security fixes.

## Reporting a vulnerability

Please do not open a public issue. Report privately through
[GitHub security advisories](https://github.com/retyc/retyc-paste/security/advisories/new)
or by email to contact@retyc.com.

Include a description, reproduction steps and the affected version. We aim to acknowledge
reports within 3 working days and to ship a fix or mitigation as quickly as possible, with
credit if you wish.

## Scope notes

- Zero-knowledge mode (browser, CLI, local MCP) must never expose the key or plaintext to the
  server: any break of this property is in scope.
- Server-side encryption mode (API plaintext, hosted MCP) is by design not zero-knowledge.
- Release artifacts are signed with cosign and carry provenance attestations; see the README
  to verify them.
