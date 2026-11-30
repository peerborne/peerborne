# Releasing

The initial release is `0.1.0`, promoted to `latest`. It remains alpha software, not production-ready. The eleven `@peerborne/*` package names must exist on npm before each can use Trusted Publishing. Bootstrap the names with a separate staged version and publish `0.1.0` through GitHub Actions with provenance.

Packages ship one ESM build. Both `import` and CommonJS `require()` resolve to it through Node.js 26.13.1 or newer's native ESM interoperability. There is no separate CommonJS compilation or compatibility bundle.

## Release allowlist and versioning

Releases contain exactly these packages, in dependency-first order:

1. `@peerborne/core`
2. `@peerborne/automerge`
3. `@peerborne/yjs`
4. `@peerborne/store`
5. `@peerborne/react`
6. `@peerborne/redux`
7. `@peerborne/index`
8. `@peerborne/vue`
9. `@peerborne/svelte`
10. `@peerborne/loro`
11. `@peerborne/tanstack-db`

Set one strict SemVer across the allowlist and update the Yarn lockfile:

```sh
npm install --global corepack@0.36.0
corepack enable
yarn install --immutable
yarn version:set 0.1.0
yarn install --immutable
yarn test:release
yarn build
yarn test:serial
```

Land the version and release changes through a reviewed pull request. After configuring Trusted Publishing for all eleven packages and obtaining release approval, create an annotated tag on a clean, synchronized `main`:

```sh
git switch main
git pull --ff-only origin main
scripts/tag-release.sh --push
```

Use `scripts/tag-release.sh` without `--push` to create the tag locally for inspection. Do not then rerun the script; push the created tag with `git push origin refs/tags/v0.1.0`. Both forms reject an existing local or remote tag. A stable version promotes to `latest`; a prerelease promotes to `next`.

## Secretless artifact validation

Artifact validation checks that every packed manifest names the canonical GitHub repository with the exact case required for npm provenance.

Pull requests, manual workflow dispatches, and `v*` tag pushes install, build, test, pack, inspect, and exercise the exact tarballs in a clean npm consumer. Validation covers ESM imports, native CommonJS loading, shared export identity, TypeScript NodeNext declarations for both module styles, and a Vite browser build. The gate also audits the installed production graph, verifies tarball identity after adding application tooling, and executes the framework-free/framework/editor, SSR and Note recovery cases in Chromium, Firefox and WebKit. The Note profile covers a bounded relay outage, retained identities, same-epoch repair and a Chromium process crash; it is not a general offline-delivery or key-recovery guarantee. Legacy CommonJS output is excluded from the package contents. Pull requests and manual dispatches have no npm environment, npm token, or OIDC permission and can never publish. A tag must exactly match the eleven package versions, use strict SemVer, and point to a commit contained in `origin/main`.

To reproduce artifact validation locally:

```sh
ARTIFACT_DIR="$(mktemp -d)"
yarn build
yarn --cwd relay-server install --immutable
yarn --cwd relay-server build
yarn exec playwright install chromium firefox webkit
yarn release:prepare "$ARTIFACT_DIR"
PEERBORNE_RELEASE_BROWSERS=chromium,firefox,webkit \
  yarn release:validate-consumer "$ARTIFACT_DIR" "$(dirname "$ARTIFACT_DIR")"
```

See [installed release acceptance](verification/release/README.md) for evidence profiles and the automated external-relay pilot. The Release workflow uploads case/audit metadata without keys or application payloads.

`release-manifest.json` records package order, filenames, contents, versions, and SHA-512 integrity. Remove the temporary artifact directory afterward.

## Prepare and reserve the npm package names

Confirm that the npm `@peerborne` scope is owned and its maintainers use 2FA. Prepare the eleven metadata-only bootstrap archives in a new directory outside the repository. This command runs locally:

```sh
yarn release:prepare-bootstrap /path/to/new-bootstrap-directory
```

The bootstrap manifest records the `0.0.0-bootstrap.0` version, package order, dist-tag, filenames, and SHA-512 integrity of each archive.

Wait for explicit approval before staging. For each new name, staging makes npm's `0.0.0-stage` placeholder public. Use npm 11.15.0 or newer. Sign in as an authorized maintainer using `npm login --registry=https://registry.npmjs.org/` and verify the account with `npm whoami --registry=https://registry.npmjs.org/`. Check the archive hashes against the manifest and stage them in manifest order under the `peerborne-bootstrap` dist-tag. In the bootstrap directory, the command for Core is:

```sh
npm stage publish ./peerborne-core-0.0.0-bootstrap.0.tgz --access public --tag peerborne-bootstrap --registry=https://registry.npmjs.org/
```

Record each stage ID. Leave the bootstrap stages pending through the verified `0.1.0` release. npm can configure Trusted Publishing once the package names exist. Each bootstrap archive contains a package manifest, README, and license and uses a version separate from `0.1.0`. See [npm's instructions for staging new packages](https://docs.npmjs.com/staged-publishing/).

## Configure Trusted Publishing

Use a protected GitHub environment named `npm-publish` with designated reviewers, deployment restricted to the intended `v*` release tags, and administrator bypass disabled. Keep `NPM_PUBLISH_ENABLED=false` until the GitHub release is approved. The publish job requires the value `true`, with GitHub Actions comparing the value case-insensitively. An unset variable leaves tag runs in validation-only mode.

For each of the eleven packages, use maintainer 2FA to add a GitHub Actions trusted publisher in its npm settings:

- GitHub organization `peerborne`
- Repository `peerborne`
- Workflow filename `release.yml`
- Environment `npm-publish`
- Allowed actions **Allow npm publish** and **Allow npm dist-tag**

A new configuration expires if its first successful publish does not complete within 48 hours. Configure trust close to the approved release and allow time for workflow validation and environment approval. See [npm's expiration rules](https://github.blog/changelog/2026-10-02-unvalidated-npm-trusted-publishing-configurations-now-expire/).

The publish job authenticates through GitHub Actions OIDC on a GitHub-hosted runner. It has `contents: read` and `id-token: write` and pins npm 11.21.1 for OIDC publication and dist-tag updates. Validation jobs have no OIDC permission. See [npm Trusted Publishing](https://docs.npmjs.com/trusted-publishers/) and [OIDC dist-tag permissions](https://docs.npmjs.com/trusted-publishers/#managing-dist-tags-with-trusted-publishing).

## Publishing and recovery

The tag workflow always validates first. It then publishes each tarball under a unique temporary staging dist-tag. For every package/version it:

1. Reads the registry integrity.
2. Skips an already-published artifact only when its integrity exactly matches the validated tarball.
3. Fails without promotion when the same version has different integrity.
4. Publishes missing artifacts under the temporary staging tag.
5. Verifies all eleven registry integrities.
6. Promotes all eleven to `latest` or `next` only after all versions exist and match.

Registry publication and dist-tag updates are not atomic. A failure can leave a subset under the staging tag or a subset of final dist-tags promoted. Rerunning the same tag workflow is safe for matching artifacts and resumes promotion; never replace a published version. Investigate any integrity mismatch rather than retrying around it.

After publication, verify each package/version and final dist-tag with `npm view`, install all eleven into a fresh consumer, and compare registry integrity with `release-manifest.json`. Check that npm shows provenance for each version and links it to the GitHub release workflow. Remove obsolete temporary staging tags after verification if desired.

## Release notes

The workflow does not create a GitHub Release and does not generate release notes. Create the GitHub Release and write/review its notes manually after npm verification. Keep release-PR body and release-note automation as separate future work; do not imply that npm publication is atomic.
