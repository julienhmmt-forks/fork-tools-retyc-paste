# Contributing

Thanks for helping out. Please open an issue before large changes.

## Setup

Go 1.27+, [bun](https://bun.sh) (the frontend never uses Node/npm) and golangci-lint 2.x.
Run `make help` for the available targets. Before pushing: `make lint test`.

## Commits

- One logical change per commit.
- Message in English, imperative mood, prefixed with a [gitmoji](https://gitmoji.dev) shortcode:
  `:sparkles: Add burn-after-reading to the CLI`.
- The release changelog is grouped by gitmoji, so pick the right one:

| Gitmoji | Use |
|---|---|
| `:sparkles:` | New feature |
| `:bug:` / `:ambulance:` | Bug fix / critical fix |
| `:lock:` | Security fix |
| `:zap:` | Performance |
| `:recycle:` / `:art:` | Refactor / structure |
| `:memo:` | Documentation |
| `:white_check_mark:` | Tests |
| `:construction_worker:` / `:package:` / `:arrow_up:` | CI / build / dependencies |

## Pull requests

Keep them focused, include tests, and update `docs/SPEC.md` for any protocol change (crypto
format or API changes must bump the spec version). By contributing you agree that your work is
licensed under AGPL-3.0-only.
