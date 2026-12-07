// Sets the version of the JS packages: `bun run bump 0.2.0` (from js/).
// See docs/releasing-js-packages.md.
import { $ } from "bun";

const version = Bun.argv[2] ?? "";
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error("usage: bun run bump <X.Y.Z[-pre]>");
  process.exit(2);
}

const root = `${import.meta.dir}/../`;

/** Replaces the single match of re in a file, keeping the rest byte for byte. */
async function replaceOnce(path: string, re: RegExp, to: string): Promise<void> {
  const file = Bun.file(root + path);
  const src = await file.text();
  if ((src.match(new RegExp(re.source, re.flags + "g")) ?? []).length !== 1) {
    throw new Error(`${path}: expected exactly one match for ${re}`);
  }
  await Bun.write(file, src.replace(re, to));
  console.log(`${path}: ${version}`);
}

const semver = String.raw`\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?`;
await replaceOnce("client/package.json", new RegExp(`"version": "${semver}"`), `"version": "${version}"`);
await replaceOnce("client/src/client.ts", new RegExp(`export const VERSION = "${semver}";`), `export const VERSION = "${version}";`);

// Refreshes the workspace versions in bun.lock.
await $`bun install`.cwd(root).quiet();
console.log(`bun.lock updated

Next: bun run check && bun test, commit, merge, then on master:
  git tag js/v${version} && git push origin js/v${version}`);
