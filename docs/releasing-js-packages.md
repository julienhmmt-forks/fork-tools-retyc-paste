# Releasing the JS packages

The bun workspace in `js/` publishes one npm package today:
[`@retyc/paste`](https://www.npmjs.com/package/@retyc/paste) (`js/client`), the zero-knowledge
client library.

It is released by pushing a `js/vX.Y.Z` tag, independently of the Go binary (`vX.Y.Z` tags).
The [`Release JS`](../.github/workflows/release-js.yml) workflow publishes it with
[npm trusted publishing](https://docs.npmjs.com/trusted-publishers): no token, and every
version gets signed provenance linking it to the commit and workflow run that built it.

## Release a new version

1. From an up-to-date `master`, create a branch and set the version:

   ```sh
   git switch -c chore/js-v0.2.0
   cd js
   bun run bump 0.2.0
   bun run check && bun test
   ```

   `bun run bump` sets the version in `js/client/package.json`, in the `VERSION` constant of
   `js/client/src/client.ts` (sent in the User-Agent) and in `bun.lock`.

2. Commit, open a pull request and merge it:

   ```sh
   git add js/client/package.json js/client/src/client.ts js/bun.lock
   git commit -m ":bookmark: Release @retyc/paste 0.2.0"
   ```

3. Tag the merge commit on `master` and push the tag:

   ```sh
   git switch master && git pull
   git tag js/v0.2.0
   git push origin js/v0.2.0
   ```

4. Approve the `npm` environment deployment in the workflow run if it asks for a reviewer.
   The workflow then:
   - checks that the tag is on `master` and that the package version equals the tag;
   - runs `check` and the tests, and builds;
   - packs the package with `bun pm pack` and publishes it.

5. Check the version on npmjs.com: it shows a provenance badge.

### Pre-releases

`bun run bump 0.2.0-beta.1` and the tag `js/v0.2.0-beta.1` publish under the `next`
dist-tag, so `npm install @retyc/paste` keeps resolving to the latest stable version.
Install a pre-release with `@retyc/paste@next`.

### Choosing the version

Semantic versioning on the `@retyc/paste` public API (`js/client/src/index.ts`) and on the
MCP command line. While the major version is 0, a breaking change bumps the minor version.
A new crypto format version in `docs/SPEC.md` needs at least a minor release so the client
can read it.

## If something goes wrong

- **Version mismatch**: the workflow stops before publishing. Delete the tag
  (`git push --delete origin js/v0.2.0 && git tag -d js/v0.2.0`), fix the versions, tag again.
- **Failed after the publish step**: re-run the workflow. A version already on npm is
  skipped, so the run does not fail on it.
- **`404` or `ENEEDAUTH` on publish**: the trusted publisher settings on npm do not match the
  run (repository, workflow file name, environment). See the one-time setup below.
- **A bad version is out**: npm versions cannot be reused. Deprecate it
  (`npm deprecate @retyc/paste@0.2.0 "use 0.2.1"`) and release a fix; unpublishing is only
  allowed within 72 hours.

## One-time setup

Already done once the packages exist on npm; kept here for a new package or a new maintainer.

1. **First publication, by hand.** A trusted publisher can only be added to an existing
   package. From `js/`, with an npm account that has 2FA (passkey):

   ```sh
   bun run build
   (cd client && bun publish --access public)
   ```

   Authentication opens the browser.

2. **Trusted publisher on npm**, on the package page: *Settings → Trusted Publisher → GitHub
   Actions*:

   | Field | Value |
   |---|---|
   | Organization or user | `retyc` |
   | Repository | `retyc-paste` |
   | Workflow filename | `release-js.yml` |
   | Environment name | `npm` |

   Then *Settings → Publishing access*: "Require two-factor authentication and disallow
   tokens". Trusted publishing keeps working.

3. **`npm` environment on GitHub**: *Settings → Environments → New environment* `npm`:
   - Deployment branches and tags: *Selected branches and tags*, add the tag rule `js/v*`.
   - Required reviewers: the maintainers allowed to release.
   - No secret.
