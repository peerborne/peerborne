# Releasing

The initial release is `0.1.0`, promoted to `latest`. It remains alpha software, not production-ready. The eleven `@peerborne/*` library packages are not yet published to npm. The first release is a bootstrap operation; a successful artifact-validation run does not prove npm authorization or provenance will succeed.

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

Land the version and release changes through a reviewed pull request. On a clean, synchronized `main`, create an annotated tag:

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

## Required first-release setup

Before pushing the first tag:

1. Confirm the npm `@peerborne` scope is owned and all maintainers use 2FA.
2. Create a short-lived granular npm token with bypass 2FA enabled and only the scope/package write access needed for bootstrap publication and dist-tag changes. Enter it directly into the GitHub environment secret; never put the token in chat, source, shell arguments, or logs.
3. Create a protected GitHub environment named `npm-publish`; store the token only as its `NPM_TOKEN` environment secret.
4. Require designated reviewers for that environment, restrict deployment branches/tags to the intended `v*` release tags, and disable administrator bypass. These controls are mandatory because a tag push is the publication approval boundary.
5. Create the repository variable `NPM_PUBLISH_ENABLED` with value `true` only when publication is operationally enabled. Missing or any other value leaves tag runs in validation-only mode.

For the initial bootstrap, the publish job uses `NPM_TOKEN` and runs `npm whoami` before registry changes. When that secret is absent, it uses GitHub Actions OIDC; this requires trusted publishers to have already been configured for all eleven packages. It has only `contents: read` and `id-token: write`; the latter supports trusted publishing and npm provenance. Validation jobs do not receive that permission.

## Publishing and recovery

The tag workflow always validates first. It then publishes each tarball under a unique temporary staging dist-tag. For every package/version it:

1. Reads the registry integrity.
2. Skips an already-published artifact only when its integrity exactly matches the validated tarball.
3. Fails without promotion when the same version has different integrity.
4. Publishes missing artifacts under the temporary staging tag.
5. Verifies all eleven registry integrities.
6. Promotes all eleven to `latest` or `next` only after all versions exist and match.

Registry publication and dist-tag updates are not atomic. A failure can leave a subset under the staging tag or a subset of final dist-tags promoted. Rerunning the same tag workflow is safe for matching artifacts and resumes promotion; never replace a published version. Investigate any integrity mismatch rather than retrying around it.

After publication, verify each package/version and final dist-tag with `npm view`, install all eleven into a fresh consumer, and compare registry integrity with `release-manifest.json`. Remove obsolete temporary staging tags after verification if desired.

## Trusted publishing

The bootstrap token is needed for the first publication because trusted publishing can only be configured for existing packages. After all eleven packages exist, configure each package's npm trusted publisher with:

- GitHub organization: `peerborne`
- Repository: `peerborne`
- Workflow filename: `release.yml`
- Environment: `npm-publish`
- Allowed operations: direct publishing and dist-tag management

The workflow pins npm 11.21.1, which supports OIDC for both package publication and dist-tag promotion. Verify a release through OIDC before removing the environment's `NPM_TOKEN` and revoking the bootstrap token. `npm whoami` does not validate OIDC permissions. See npm's [trusted publishing documentation](https://docs.npmjs.com/trusted-publishers/#managing-dist-tags-with-trusted-publishing) and [setup prerequisites](https://docs.npmjs.com/cli/v11/commands/npm-trust/#prerequisites).

## Release notes

The workflow does not create a GitHub Release and does not generate release notes. Create the GitHub Release and write/review its notes manually after npm verification. Keep release-PR body and release-note automation as separate future work; do not imply that npm publication is atomic.
