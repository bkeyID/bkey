# Releasing

## Per-package releases

Each package is released independently using **per-package tags**. CI detects the tag prefix and publishes only the matching package.

| Tag pattern | Publishes | Registry |
|-------------|-----------|----------|
| `sdk-v0.2.0` | `@bkey/sdk` | npm |
| `cli-v0.2.0` | `@bkey/cli` | npm |
| `node-v0.2.0` | `@bkey/node` | npm |
| `login-v0.1.0` | `@bkey/login` | npm |
| `doc-verify-v0.1.0` | `@bkey/doc-verify` | npm |
| `captcha-v0.1.0` | `@bkey/captcha` | npm |
| `python-v0.2.0` | `bkey-sdk` | PyPI |

## Step-by-step

### 1. Bump the version

Only bump the package you're releasing:

```bash
# For @bkey/sdk
# Edit: typescript/packages/sdk/package.json → "version": "0.2.0"

# For @bkey/cli
# Edit: typescript/packages/cli/package.json → "version": "0.2.0"

# For @bkey/node
# Edit: typescript/packages/node/package.json → "version": "0.2.0"

# For @bkey/login
# Edit: typescript/packages/login/package.json → "version": "0.1.0"

# For @bkey/doc-verify
# Edit: typescript/packages/doc-verify/package.json → "version": "0.1.0"

# For @bkey/captcha
# Set the version in typescript/packages/captcha/package.json.

# For bkey-sdk (Python)
# Edit: python/pyproject.toml → version = "0.2.0"
```

> The CLI's `bkey version` output and `bkey.__version__` are derived from
> `package.json` / `pyproject.toml` at build/import time — you do not need to
> edit any source file separately.

### 2. Commit and push

```bash
git add -A
git commit -m "chore: bump @bkey/sdk to 0.2.0"
git push
```

### 3. Create a GitHub release

For the first CAPTCHA release, deploy the service to production and verify the
full flow there. Start on a website, approve on a supported phone, and confirm
the result on the website server. Record the evidence in
[#117](https://github.com/bkeyID/bkey/issues/117) before publishing the
`captcha-v` GitHub release. Publishing that release triggers public npm
publication.

```bash
# SDK release
gh release create sdk-v0.2.0 --title "@bkey/sdk v0.2.0" --generate-notes

# CLI release
gh release create cli-v0.2.0 --title "@bkey/cli v0.2.0" --generate-notes

# Login release
gh release create login-v0.1.0 --title "@bkey/login v0.1.0" --generate-notes

# Doc-verify release
gh release create doc-verify-v0.1.0 --title "@bkey/doc-verify v0.1.0" --generate-notes

# CAPTCHA release after production verification
gh release create captcha-v0.1.0 --title "@bkey/captcha v0.1.0" --generate-notes

# Python release
gh release create python-v0.2.0 --title "bkey-sdk v0.2.0" --generate-notes
```

CI automatically publishes to the correct registry.

`@bkey/cli` depends on `@bkey/sdk` and `@bkey/doc-verify` at the exact
versions in this repo. Release those first and wait for them to be on npm:
the CLI's publish job stops if either version is missing.

### 4. Verify

```bash
# npm
npm view @bkey/sdk version
npm view @bkey/cli version
npm view @bkey/node version
npm view @bkey/login version
npm view @bkey/doc-verify version
npm view @bkey/captcha version

# PyPI
pip index versions bkey-sdk
```

## Multiple packages in one session

If both SDK and CLI change together:

```bash
# Bump both versions, commit, push
git commit -m "chore: bump sdk to 0.2.0, cli to 0.2.0"
git push

# Create two separate releases
gh release create sdk-v0.2.0 --title "@bkey/sdk v0.2.0" --notes "..."
gh release create cli-v0.2.0 --title "@bkey/cli v0.2.0" --notes "..."
```

Each triggers its own CI job independently.

## Manual publishing (if needed)

Always use `pnpm publish` (not `npm publish`) for TypeScript packages — pnpm resolves `workspace:*` dependencies to actual version numbers.

```bash
cd typescript
pnpm --filter @bkey/sdk publish --access public --no-git-checks
pnpm --filter @bkey/cli publish --access public --no-git-checks
```

For Python:
```bash
cd python
uv build && uv publish --token YOUR_TOKEN
```

## Provenance

Publishes run from GitHub Actions with provenance, so npm records a signed
attestation linking the tarball to the workflow run and commit that built it.
The package page shows a **"Built and signed on GitHub Actions"** badge, and
`npm audit signatures` verifies it.

Do not remove any of these from `publish-npm.yml`:

- `permissions: id-token: write` on each publish job (the OIDC token npm
  exchanges for the attestation)
- both `--provenance` **and** `NPM_CONFIG_PROVENANCE: "true"`. pnpm 9 accepts
  `--provenance` without complaint but does not forward it to npm — the flag
  alone silently produces an unsigned publish. The env var does reach npm.
- the **Verify provenance attestation attached** step, which polls the registry
  after publishing and fails the job if no attestation is present. Provenance
  failing silently is the whole problem; this step is what makes the claim on
  this page checkable rather than aspirational.

Provenance also requires an `NPM_TOKEN` that is a **granular** access token
(classic automation tokens cannot attach provenance), and both repo and package
must be public — all true here.

Verify any release by hand with:

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  "https://registry.npmjs.org/-/npm/v1/attestations/@bkey%2f<pkg>@<version>"
```

`200` means the attestation is there; `404` means it is not.

> **Known gap:** `@bkey/login@0.1.0` was published before this was fixed and has
> **no** provenance attestation. It cannot be added retroactively — a republish
> of the same version is not possible. The next version will carry one.

## Token expiry

npm access tokens expire, and an expired token fails a *new*-package publish
with a confusing `404 Not Found - PUT` rather than a `401` — npm masks auth
failures on package names it will not confirm exist. If a publish 404s on PUT,
check the token's expiry date before assuming a scope or permission problem.

## First publish of a new package

npm has no record of a scoped package until its first successful publish, so the
first release of a new `@bkey/*` package needs the publishing token to have
permission to **create** packages in the `@bkey` scope — not just write to
existing ones. If the first release fails with `404 Not Found - PUT`, that is
almost always the token's scope, not a missing `--access public`.

After the first publish, confirm the package is public and provenance attached:

```bash
npm view @bkey/<pkg> --json | grep -E '"name"|"version"'
npm audit signatures
```

## Required secrets

Set in repo Settings → Secrets → Actions:

| Secret | Purpose |
|--------|---------|
| `NPM_TOKEN` | npm **granular** access token with read/write on the `@bkey` scope, including permission to create new packages. Classic tokens cannot attach provenance. |
| `PYPI_TOKEN` | PyPI API token scoped to `bkey-sdk` |

## Rust releases

Rust crate is published manually (no CI yet):

```bash
cd rust
# bump version in Cargo.toml
cargo publish
```
