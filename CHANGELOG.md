# Changelog

All notable changes to the packages in this repo are tracked here. Packages are versioned independently — see the per-package sections below.

This repo follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [SemVer](https://semver.org/spec/v2.0.0.html). Pre-1.0 minor releases may include small breaking changes; those are called out explicitly under **Breaking**.

---

## `@bkey/doc-verify` 0.1.0 — unreleased

### Added

- **A standalone checker for BKey-signed PDFs.** `verifyPdf(bytes, { original })` reads the proof attached to a signed PDF and checks every signer's signature, that it covers this envelope and document, that the key belongs to the signer's DID, and that any answers typed into the document are the ones signed. It needs no BKey account and makes no request; `npx @bkey/doc-verify signed.pdf --original original.pdf` runs it from a terminal. The answer is `valid`, `invalid` or `unverifiable`, with a reason code and a list of what was not checked. The format is written up in `specs/doc-sign-proof.md` so the check can be rebuilt independently.
- **Signer groups ("any M of these N").** A proof with `groups` is checked group by group: who signed is counted again from the signatures that check, each member's signed request must name the group, its threshold and its size as the proof states them, and a proof that lists a member twice, presents a member who did not sign as a signer, or says something about a group this package does not know is not passed. `result.groups` gives each group's outcome and a line such as "2 of 3 required; 2 signed (…)". A document with no group is checked exactly as before. The members of a group are bound too: a group names its members and a hash of them, the hash is made again here from a list that must be written one way only, every member must be accounted for exactly once, and a member counts only when what they signed (their request, or BKey's record for an email-link signer) names the group's rule and that hash, and only in their own seat (the DID or address the members name for it). A group without its members and their hash is refused. A member invited by address who signed in the app cannot be confirmed from the file and is not counted (`group_seat_unconfirmed`). The server's own vectors, two accepted and thirteen refused, are run as they stand. Written from bkey-id-backend pull requests 1154 and 1163, which are not merged: the format may still change.

- **`valid` now says what it is valid for, and you can name the signers you expect.** Anyone can change a PDF, make a key, name a DID after it and write a proof under that DID; such a file passed every check and printed a bare `VALID`. It still passes the checks (a key did sign it), but the text output now reads `VALID for these keys` (`VALID by BKey's records` when no signer holds a key, both when some do), with a line under it saying what that rests on and that neither BKey as the issuer nor the holder of each key is confirmed, and `notChecked` always has `issued_by_bkey`. New: `expectedSigners` on `verifyPdf` and `verifyProof`, and a repeatable `--signer <did>` on `bkey-doc-verify` and on `bkey docsign verify --offline`. With it, every DID named must have a signature that checks (for a member of a signer group, one the group counted), or the result is `expected_signer_missing`; a signer with any other DID, or none, is `unverifiable` (`signer_not_expected`). `isDid` is exported for the flag's check. Exit codes without the flag are unchanged. The first line of the text output for a valid file changed; do not parse it, use `--json` or the exit code. The package still does not read the PDF's seal.

- **A signer identified by the sender, not by BKey.** A third kind of signer, `embedded_sender_vouched`: someone who signed from a link the sender's own product showed them, with no key and no mailbox shown. BKey's record of the signing is checked as a record of that kind and no other (`typ` `bkey-docsign-embedded+jws`, `method`, a named `vouchedBy`); an email-link record under such an entry fails, and the reverse. The signer is reported as "Identified by <sender>, not by BKey" in the result (`identityStatement`, `identifiedBy`), in the text output and in `notChecked`. A kind this package does not know stays `unverifiable`. Written from bkey-id-backend pull request 1158, which is not merged: the format may still change.

- **The checker as one HTML file.** `pnpm --filter @bkey/doc-verify build:html` writes `dist/bkey-doc-verify.html`: one page, with the checker and its dependencies inline, that can be saved and opened from disk with the network off. It takes the signed PDF, optionally the original and the DIDs you expect, and shows the text the command prints, from the same formatter. It never uses the network (no `--online`): a signer who needs it is `unverifiable`. Its Content-Security-Policy allows no source at all and its one script and style only by hash. Built from source for now; it is not published, hosted or attached to a release. Run in Chrome only.

## `@bkey/sdk` 0.3.0 — unreleased

Published package is still 0.2.0. Ships together with the 0.2.1 notes further down.

### Added

- **Document signing: `bkey.docSigning`.** Send a PDF to people for signature and follow it to completion. Nothing is signed by the caller: each signer approves on their own phone.
  - `uploadDocument`, `createEnvelope`, `send`, `get`, `list`, `void`, `auditTrail`, `downloadUrl`, and the public `verify` (sends no credentials) wrap the `/v1/doc-signing` routes one to one.
  - `sendForSignature({ file, filename, signers })` uploads, creates and sends in one call. A signer can be a bare email address or DID; a signer without `placements` gets a default signature box on the last page (room for 20; beyond that, explicit `placements` are required).
  - `waitForCompletion(id, { timeoutMs, pollIntervalMs })` polls with a growing delay, keeps waiting through dropped connections, and rejects with `DocSigningIncompleteError` (voided, expired, failed) or `DocSigningTimeoutError`.
  - Every POST carries `X-Idempotency-Key`: generated per call, or pass `idempotencyKey` to make a retry safe.
  - A failure to renew the access token is `unauthenticated` only when the token endpoint refused the credentials (`BKeyTokenError`, new, carries the HTTP status); an unreachable or failing endpoint stays retryable.
  - Failures are a `DocSigningError` with the API's `code`, the HTTP `status`, and a `reason` such as `envelope_not_found`, `not_draft` or `file_too_large`.
- `list` returns `{ items, nextCursor }`. The API has no cursor yet, so `nextCursor` is `null` today.
- `downloadUrl` links to the PDF as uploaded. The API does not serve the signed copy yet; it reaches the owner and the signers by email on completion.
- **Signer groups ("any M of these N").** `groups` on `createEnvelope` and `sendForSignature`, `group` on a signer, `envelope.groups` and `signer.groupId` on read, the signer status `not_needed`, and `groups` / `group` on `verify`. In a sequential `sendForSignature`, members of one group share a step. `waitForCompletion` rejects with `reason: 'group_threshold_unreachable'` when a group can no longer reach its threshold, instead of waiting for the timeout. The server feature is behind a flag (bkey-id-backend #1149 to #1154); until it is on, a request with a group is refused with `quorum_disabled`.
- **Embedded signing.** `createEmbeddedLink(envelopeId, signerId, { returnUrl?, expiresInSeconds? })` returns a short-lived signing link for one signer; `deliverBy: 'embedded'` on a signer and `allowEmbeddedSigning` on the envelope; `DOCSIGN_EMBED_SCOPE` (`docsign:embed`); `assurance`, `identifiedBy` and `identityStatement` on `verify`'s signers. Every call makes a new link, so it takes no `idempotencyKey`. A signature made through such a link is recorded as "Identified by <sender>, not by BKey". The server feature is behind a flag (bkey-id-backend #1155 to #1158).
- **`remind(id, { signerId? })`.** The owner asks the signers who have not answered again, by email; with `signerId`, one signer. Resolves with `{ envelopeId, reminded, signers: [{ signerId, result }] }`, where `result` is `reminded`, `not_waiting`, `too_soon`, `signer_limit`, `envelope_limit`, `no_email`, `embedded_only` or `failed` (`RemindResult`, `RemindSignerResult`). The server's limits arrive as results, not errors. Wraps `POST /v1/doc-signing/envelopes/:id/remind` (bkey-id-backend #1160, #1161).

- **`getCertificate(id)`.** The Certificate of Completion of a completed envelope: a separate PDF saying how it was signed, made when asked for. Resolves with `{ bytes, filename, contentType }` once the answer is checked to be a PDF. The owner and every recipient with an account may read it; a recipient's copy masks other people's addresses and has no IP address or device. Rejects with `not_completed` until the envelope is completed, and with a retryable `unavailable` when the server could not seal it. Needs `docsign:read`.
- **Templates.** A template is a saved document with named roles and the fields each role fills; an envelope started from one is a copy and does not change when the template does. `createTemplate`, `listTemplates` (`{ items, nextCursor }`, without roles and fields), `getTemplate`, `updateTemplate` (`roles` and `fields` are replaced together), `archiveTemplate`, `unarchiveTemplate`, `deleteTemplate` and `useTemplate(id, { recipients: [{ roleKey, signerEmail | signerDid, name? }], title?, message?, expiresInDays?, activate? })`, which returns the envelope: a draft unless `activate` is true. An envelope made this way has `metadata.templateId`. New error reasons: `template_not_found`, `template_archived`, `template_limit`, `template_step_gap`. Not included: fields a signer fills in on a template, bulk send from a template, and importing templates from a file.
- **Bulk send.** `bulkSend(templateId, { rows })` sends one template to a list of people, one envelope for each row, made by the server after the call returns; `listBulkSends`, `getBulkSend` (the counts and one page of rows) and `cancelBulkSend` follow and stop it. A row is `pending`, `sent` or `failed`; one a cancel stopped is `failed` with the reason `canceled` (`BULK_SEND_ROW_CANCELED`). A list past the API's limits (`BULK_SEND_LIMITS`: 500 rows, 4 MiB of JSON) is refused before any request. A refused list is a `DocSigningError` with the reason `bulk_send_rows_invalid` and the rows in the new `problems`; other reasons are `bulk_send_disabled` (the API has it off unless the deployment turns it on), `bulk_send_daily_cap` and `bulk_send_not_found`. The first two are not `retryable`.
- **Fields a signer fills in.** `SignerInput.fields` (and so `createEnvelope` and `sendForSignature`) takes `FillInField`s: a `text` or a `checkbox` box with `label`, `required`, `prefill`, `readOnly` and, for text, `options` (`preset`, `maxLength`). The API's rules for them (`FILL_IN_FIELD_LIMITS`; only a signer with a signature placement; a read-only field needs a prefill) are checked before any request, so a body it would refuse costs no uploaded document: `DocSigningError` with the reason `invalid_fields`. `fillInFieldProblem` and `fillInFieldsProblem` are exported. The API refuses fields with `fillable_fields_disabled` unless the deployment has turned them on. `EnvelopeSigner.placements[].type` may now also be `text` or `checkbox`.

## `@bkey/cli` 0.3.1 — 2026-09-04

### Added

- **`bkey clients` — the developer dashboard, headless.** `list`, `get`, `create`, `update`, `rotate-secret`, `revoke`, `analytics`, `enable-personas`, `logo`, and `claim` manage the signed-in developer's "Login with bkey" OAuth clients from the terminal, so an agent on the developer's machine can set up and operate an integration end to end. `create` and `rotate-secret` print the secret once **and** push it end-to-end encrypted to the phone's vault (one approval on the phone; `--no-vault` to skip), where `bkey wrap` / `bkey proxy` can use it without the value ever appearing in a transcript. Every command takes `--json`. Runs as the human profile only — the API rejects agent `client_credentials` tokens for client management.
- The `bkey` skill now covers adding "Login with bkey" to an app and managing its clients.

### Internal

- `bkey vault store`'s X25519 → AES-256-GCM envelope moved to `lib/vault-e2ee.ts` and is shared with `bkey clients`.

## `@bkey/login` 0.1.1 — 2026-09-04

Configurable, safer request deadlines ([#88](https://github.com/bkeyID/bkey/issues/88)).

### Changed

- **Default request deadline is 30 seconds, was 5.** A cold bkey deployment was
  measured taking more than five seconds on `rotateClientSecret()`; a deadline
  that fires on a request the server then completes loses the only copy of a
  one-time credential. Exported as `DEFAULT_REQUEST_TIMEOUT_MS`.
- **`handleCallback()` now bounds the authorization-code exchange and the
  JWKS fetch.** They previously had no deadline at all, so a stalled token
  endpoint hung the relying party's callback route indefinitely.

### Added

- **`timeoutMs` on every operation.** `registerClient()`, the client-management
  helpers, `claimRegisteredClient()`, `createBkeyLogin({ timeoutMs })`,
  `handleCallback(url, expected, { timeoutMs })`, and `revoke*Token(token,
  { timeoutMs })`. A non-positive or non-finite value rejects with
  `invalid_argument` before any request is sent.
- **`request_timeout` error code.** An expired deadline rejects with a
  `BkeyLoginError` (code `request_timeout`, the platform `TimeoutError` on
  `cause`) instead of leaking the runtime's `DOMException`. A caller's own
  `AbortSignal` abort still passes through untouched.
- **"Timeouts and retries" README section** naming which operations are safe
  to retry after a timeout and which are not (`registerClient()`,
  `rotateClientSecret()`, `handleCallback()`).

---

## `@bkey/login` 0.1.0 — 2026-09-03

First release. `npm install @bkey/login`.

> Published without a provenance attestation — `pnpm publish --provenance`
> silently dropped the flag. Fixed for subsequent releases; it cannot be added
> to 0.1.0 retroactively.

### Added

- **Dynamic client lifecycle helpers:** `getRegisteredClient()`,
  `updateRegisteredClient()`, `rotateClientSecret()`,
  `deleteRegisteredClient()`, and `claimRegisteredClient()` now expose the
  backend client management operations.
- **Registration management values:** `registerClient()` now returns the
  per-client management URI, the one-time registration access token, the
  client-secret expiry, and the registered metadata needed by the SDK.
- **Registration cancellation:** `registerClient()` accepts an `AbortSignal`;
  discovery and registration retain a five-second SDK deadline.
- **OAuth client logo upload:** `uploadRegisteredClientLogo()` sends a raw PNG
  with the existing registration management credential and returns its public
  CDN URL. Registration and management results now expose `logoUri` when the
  backend returns one. The SDK rejects invalid sizes before upload and rejects
  unsafe logo URL schemes in server responses.

### Fixed

- **Production client management:** lifecycle helpers accept the production
  `id.bkey.id` issuer with its server-issued `api.bkey.id` management URI while
  continuing to reject untrusted cross-origin values.
- **Lifecycle response handling:** management and registration errors support
  both BKey's deployed nested envelope and the flat OAuth envelope. Optional
  metadata remains optional, while malformed strings, numbers, arrays, and
  secret-rotation timestamps now fail with a typed SDK error.
- **Registration request hardening:** discovery and registration reject
  redirects and share a five-second operation deadline.
- **Default issuer corrected to `https://id.bkey.id`** (was `https://auth.bkey.id`). `auth.bkey.id` serves an OIDC discovery document that declares `"issuer": "https://id.bkey.id"`, so every conformant client — Auth.js/oauth4webapi and this package's own `fetchDiscovery` — rejected the old default with `issuer_mismatch` before sign-in could start. The out-of-the-box `BkeyProvider({ clientId, clientSecret })` was therefore unusable without an explicit `issuer` override. `BKEY_DEFAULT_ISSUER`, the `registerClient` example, the Next.js quickstart's register script, and all README/JSDoc snippets now use the self-consistent host.

### Changed

- **`jose` upgraded to 6.x** (from `~5.9.0`). v6 is Web Crypto-only; this
  package never used the Node `KeyObject` path, and the id_token verification
  call shape is unchanged — `createRemoteJWKSet(new URL(jwks_uri))` plus
  `jwtVerify(..., { algorithms: ['EdDSA'], requiredClaims, clockTolerance })`
  all behave identically under v6. Verified against a live JWKS endpoint in
  the package's own test suite.
- **Declared a Node floor (`engines.node: >=20.19.0`)**, matching `@bkey/sdk`
  and `@bkey/node`. The package had no `engines` field, so npm gave installers
  no signal at all before the first publish.
- **Registration response validation:** `registerClient()` now requires
  `client_id`, `registration_client_uri`, and the anonymous management token.
  Confidential registrations must also include the issued client secret and
  its expiry. Other metadata remains optional, and malformed fields are
  rejected instead of coerced.
- **Quickstart defaults to production** (`https://id.bkey.id`) instead of `staging-api.bkey.id`. Login with bkey is enabled in production, and the App Store build of the bkey app is enrolled there — so the documented path now works with the app a developer already has. Staging remains available via `BKEY_ISSUER`, and both READMEs document the environment/issuer table plus the `auth.bkey.id` pitfall.

---

## `@bkey/cli` 0.4.0 — unreleased

Published package is still 0.3.0.

### Added

- `bkey docsign certificate <id> [-o <file>] [--force]` saves the Certificate of Completion of a completed request. It refuses to overwrite a file without `--force`, writes the whole file or none of it, and prints the path, size and SHA-256 (`--json` for the same as an object).
- `bkey docsign templates list | get <id> | create <file> | use <id> | delete <id>`. `create <file> --name <text> --role <role[=name]>…` uploads a PDF and saves it as a template in which every role is a signer with one default signature box on the last page (at most 20 roles; `--sequential`, `--expires-in-days`, `--message`, `--description`). `use <id> --signer <role>=<email-or-did>…` starts a request from it, the part after `=` written as for `send --signer`; it makes a draft and asks nobody unless `--send` is given. `delete` needs `--yes`. Every one takes `--json`. Templates with other field types, viewer or cc roles, or boxes placed by hand are made with the SDK.
- `bkey docsign bulk send <template-id> --csv <file> --yes | status <template-id> <bulk-send-id> [--rows <state>] | list <template-id> | cancel <template-id> <bulk-send-id>`. `send` reads the list from a CSV file whose first line names the columns (`email` or `did`, `name`, `message`; `<role>.email`, `<role>.did`, `<role>.name` for a template with several roles), checks every row before calling the API, names each problem by the file's line, and sends nothing without `--yes`. `--skip-invalid` sends the rows the API accepts and lists the others.
- `bkey docsign send … --fields <json-file>` gives signers boxes to fill in before they sign. The file is a JSON object whose keys are signers' addresses, as given to `--signer` or `--group`, each with a list of fields. An address that is not a signer, or a field the API would refuse, stops the command before anything is uploaded.
- `bkey docsign remind <id> [--signer-id <id>]` emails a reminder to the signers who have not answered and says what happened for each one. It exits 0 whenever the request could be reminded, also when the server's limits meant nobody was.
- `bkey docsign send --group "<name>:<threshold>:<signer>,<signer>,…"` declares a signer group, any `<threshold>` of whose members must sign. Repeatable. Refused before anything is uploaded: more than 5 groups, a group of fewer than 2 or more than 20 members, a threshold outside 1 to the number of members, two groups of one name, a person listed twice, and more than 20 signers in the whole request (group members included: the CLI places every signature in a default box, and there are 20). A member's name that holds a comma goes in double quotes. Whether groups are available is the server's answer (`quorum_disabled` while its flag is off).
- `bkey docsign status` shows a request's signer groups with their counts, and marks group members and signers reached only through an embedded link. `bkey docsign verify <id>` prints each group's line ("2 of 3 required; 2 signed (Ada and Ben)") and, under a signer who signed from an embedded link, "Identified by <sender>, not by BKey".
- **`bkey docsign` — send a PDF for signature from the terminal.** `send <file> --signer <email-or-did>` (repeatable; `"Name <address>"` sets the display name; `--title`, `--message`, `--expires-in-days`, `--sequential`, `--wait`), `status <id>`, `list`, `void <id>`, `audit <id>`, `download <id> -o file.pdf` and `verify <id> [--file signed.pdf]`. Nothing is signed by the CLI: each signer approves on their own phone. Every command takes `--json` and exits non-zero on failure; `verify` also exits non-zero when a signature does not check or when `--file` matches neither the signed copy nor the original. `verify` is public and needs no login.
  - `download` writes the PDF as uploaded. The API does not serve the signed copy yet; it is emailed to the owner and the signers on completion.
  - `verify` takes the request id. The API cannot look a document up by its hash yet, so a file alone is not enough; `--file` compares the file's SHA-256 with the fingerprints of the id given.
  - `verify --file signed.pdf --offline [--original original.pdf]` checks a signed PDF with no request to BKey and no login: it reads the proof inside the file and checks each signer's signature with `@bkey/doc-verify`. Exit code 0 only for `valid`, 1 for `invalid`, 2 for `unverifiable`. An id given with the file must be the one the proof is for (`envelope_mismatch` otherwise). Without `--original` the answer is `unverifiable`: the signers signed the SHA-256 of the document as it was before signing, and the signed PDF does not contain that file.

### Internal

- The CLI now has unit tests (`vitest run`) and a `typecheck` script; test sources are excluded from `dist/`.

### Breaking

- **Node.js 22.12 is now the minimum.** `@bkey/cli` had no `engines` field while
  its `commander` dependency moved to 15.x (`engines: >=22.12.0`), so npm gave
  installers no signal beyond a bare transitive `EBADENGINE` warning naming a
  package they never asked for. The floor is now declared where installers see
  it. This ships before it can bite anyone: the published 0.3.0 predates the
  `commander` bump. Node 20 reached end of life on 2026-04-30; users on it
  should upgrade the runtime rather than pin the CLI.

---

## `@bkey/sdk` 0.2.1 — unreleased

Published package is still 0.2.0.

### Changed

- **Declared `engines.node: ">=20.19.0"`.** This documents the floor
  `@noble/curves` 2.x already imposed rather than raising it — installs that
  worked keep working, and installs that would have failed now say why.

### Fixed

- **The package no longer ships its own unit tests.** `tsconfig.json` was
  missing the `"exclude": ["src/**/*.test.ts"]` that `@bkey/node` and
  `@bkey/login` already had, so `tsc` emitted `dist/client.test.js` from
  `src/client.test.ts` and `files: ["dist", "README.md"]` swept it, its
  declaration, and its source map into the tarball. `npm pack --dry-run` goes
  from 16 entries to 13; `dist/` still emits all 12 real artifacts and
  `exports`/`types` resolve unchanged. The emitted JS still imported `vitest`,
  which consumers do not install. 0.2.0 on npm contains these three files;
  they are inert unless imported, and nothing in the package's public entry
  points reaches them. The stray copy was also collected as a second test
  suite, so the reported count was 18 for 9 tests; it is now 9.

### Internal

- **`tsconfig.test.json` keeps the excluded tests typechecked.** The `exclude`
  above also removes `src/client.test.ts` from the only program that compiled
  it: `vitest run` executes tests without typechecking them, and its
  `typecheck.include` default (`*.test-d.*`) applies only under `--typecheck`,
  which no package here passes. `@bkey/sdk`, `@bkey/node` and `@bkey/login`
  each gained a `tsconfig.test.json` — `noEmit`, with the base config's
  `exclude` reset, since `extends` inherits it — run by a per-package
  `typecheck` script and `pnpm typecheck` in CI.
- **Each build `tsconfig.json` excludes the whole test-source family.**
  `"exclude": ["src/**/*.test.ts"]` alone did not match `src/*.test-d.ts`,
  which is vitest's own default naming convention for type tests, so `tsc`
  emitted `dist/client.test-d.js`, `dist/client.test-d.d.ts` and
  `dist/client.test-d.js.map` and `files: ["dist"]` published all three.
  `@bkey/sdk`, `@bkey/node` and `@bkey/login` now exclude `src/**/*.test.ts`,
  `src/**/*.spec.ts`, `src/**/*.test-d.ts` and `src/**/*.spec-d.ts`, and
  `tsconfig.test.json` still typechecks every one of them.
- **`scripts/check-pack-contents.mjs` holds both halves of that invariant.**
  For every published workspace package it fails if the tarball would contain
  a test module, if the tarball is missing a file the package's own manifest
  points at or contains no JavaScript at all, or if the package has test
  sources that no `tsconfig.test.json` program typechecks with `noEmit`.
  A test module means: a `test`, `tests`, `__test__`, `__tests__` or
  `__mocks__` path segment at any depth; a code file under `spec` or `specs`;
  or a basename containing `.test.`, `.spec.`, `.test-d.` or `.spec-d.` on a
  `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.d.ts`, `.tsx`, `.mts`, `.cts` or
  `.map` file — all case-insensitively. It deliberately does not flag
  separator variants such as `client-test.js`, prefix-only variants such as
  `client.test-data.js` where `-d` is not followed by the extension dot, nor
  non-code files outside a test directory, so a `dist/openapi.spec.json`
  fixture is not a false positive. The same `.test.` / `.spec.` / `.test-d.` /
  `.spec-d.` family decides which `src/` sources must be typechecked, and the
  `typecheck` script is validated by the config it passes to `tsc -p` rather
  than by any substring of the script, so
  `tsc -p tsconfig.json # tsconfig.test.json` no longer satisfies the gate.
  The matcher lives in `scripts/lib/pack-contents.mjs`; `pnpm test:scripts`
  unit-tests it.

---

## `@bkey/cli` 0.3.1 — unreleased

Published package is still 0.3.0.

### Changed

- **Dropped the unused `chalk` dependency.** The CLI never imported it and
  emits no ANSI styling of its own, so it was dead weight in every install.

---

## `@bkey/cli` 0.3.0 — 2026-04-19

### Breaking

- **Named profiles replace the `config.json` + `agent.json` duo.** All auth state now lives in a single `~/.bkey/profiles.json` (humans keyed by name, agents keyed by name, defaults pointer). On first 0.3.0 invocation the CLI auto-migrates any pre-existing `~/.bkey/config.json` / `~/.bkey/agent.json` into profiles named `default` and writes a one-time stderr notice. The legacy files are left on disk as a rollback aid for one release; the migration shim is removed in 0.4.0 (tracked in [#27](https://github.com/bkeyID/bkey/issues/27)).
- **Agent-mode precedence flipped.** `agent.json` (now the `agents.default` profile) no longer silently wins over a logged-in user session. Selection is now explicit: `--agent`, `BKEY_MODE=agent`, `BKEY_CLIENT_ID`+`BKEY_CLIENT_SECRET`, or `--profile <name>`. Scripts that relied on the old implicit precedence must set one of those.
- **`bkey auth logout` no longer wipes agent credentials by default.** Removes only the active human profile. Pass `--agent`, `--profile <name>`, or `--all` for broader scope.

### Added

- **Multi-profile support.** Store multiple humans and multiple agents side-by-side (e.g. `ide-agent`, `ci-agent`, `claude-code-agent`) with per-principal defaults.
- **Top-level `bkey profiles` command** — `list`/`ls`, `current`, `use <name>`, `rename`, `delete`/`rm`. `bkey profiles` with no args lists everything.
- **Profile selection flags** on every dual-mode command (`vault`, `proxy`, `wrap`, `checkout`): `--profile <name>`, `--agent`, `--human`. `BKEY_PROFILE` env var for shell workflows.
- **`bkey auth login --profile <name>`** creates a named human profile (default: `default`).
- **`bkey auth setup-agent --save --profile <name>`** saves an agent with an explicit identifier. If `--profile` is omitted, the identifier is slugified from `--name` (e.g. `--name "Deploy Bot"` → `deploy-bot`). Collisions error unless `--overwrite` is passed — avoids a silent-overwrite footgun on the second agent.
- **Approval-target DID resolution at the command layer.** `approve` / `checkout request` now resolve the target DID as `--user-did > active human profile DID > error`, so `bkey approve "msg"` under agent mode Just Works once you're logged in as a human.
- **Atomic writes.** The profile store is written via tmp-file + `fsync` + rename + directory `fsync`, with a `profiles.json.bak` rolled on every save so a single bad write cannot wipe every profile.

### Fixed

- **Device-auth login opens the correct verification URL when `--base-url` is an explicit API host.** Previously any explicit `--base-url` / `$BKEY_BASE_URL` made the CLI ignore the server's RFC 8628 `verification_uri` and reconstruct `${apiUrl}/device` instead, which only works when the API and the browser-facing `/device` page share a host. With split deployments (e.g. `api.bkey.id` + `bkey.id`) this sent the browser to a non-canonical URL. The rewrite is now restricted to loopback hosts (`localhost`, the full `127.0.0.0/8` block, `::1`), where the backend self-serves `/device` for single-process local dev; all other hosts use the server-provided URL verbatim.
- **Verification URL is parsed and validated before opening.** Replaced a `^https?://` regex with a full `URL` parse that rejects non-`http(s)` schemes and URLs carrying embedded userinfo (e.g. `https://evil.com@attacker.com/...`), closing a latent open-redirect / phishing surface when the browser launcher is handed a hostile response.
- `bkey approve` previously errored with "No user DID specified" whenever agent mode was active because `requireConfig()` dropped the saved session DID. The target DID is now resolved independently from caller identity.
- `bkey auth status` wasn't aware of competing principals; `status` and `status --agent` now show the appropriate profile view and surface the other principal's presence as a hint.
- **Refreshed access/refresh tokens are now persisted back to `profiles.json`.** Previously the SDK refreshed tokens in-memory only, so any human-mode CLI invocation that triggered a refresh would burn the refresh token — the next invocation failed with "refresh token already used". A new `createClient()` helper wires the SDK's `onTokenRefresh` + `reloadConfig` hooks automatically for every command that uses a human-profile principal. (Latent in 0.2.x; would have shipped as a regression at 0.3.0.)
- **`setup-agent` default `--scopes` trimmed** from a laundry list that included `payment:*`, `vault:*`, `signing:*` down to just `approve:action` — the minimum needed for the common case (CIBA approval agent) and a strict subset of what any user session grants. Users that need broader agents should pass `--scopes` explicitly. Previous default broke on any session whose grant didn't include all listed scopes (error: *"cannot grant scopes beyond your own"*).

### Changed

- **`$BKEY_API_URL` is now the preferred env var for the API base URL.** `$BKEY_BASE_URL` still works as a fallback but emits a one-time deprecation notice on stderr; the two names previously collided with a similarly named backend variable that carries different semantics. An additional one-time warning fires when both names are set and differ (`$BKEY_API_URL` wins in that case) so a silent host change doesn't slip through during upgrade. Help text for `--base-url` updated accordingly. Precedence: `--base-url` flag > `$BKEY_API_URL` > `$BKEY_BASE_URL` (deprecated) > `https://api.bkey.id`.

### Internal

- Consolidated principal/profile resolution into `requireConfig({ principal, profile, agent, human })` with a single precedence chain.
- Added `createClient(opts)` / `wireHumanProfilePersistence(api, name)` in `src/lib/config.ts`; every command that builds an SDK client goes through them.
- Extracted the legacy `config.json` / `agent.json` read paths into a one-shot migration shim.
- New `src/lib/profiles.ts` owns all on-disk state; `config.ts` is now thin.

---

## `@bkey/sdk` 0.2.0 — 2026-04-18

### Added

- **Agent payments (x402)** — new methods on the `BKey` client:
  - `authorizeX402Payment({ amountCents, recipientAddress, chainId, ... })` — authorize a USDC-on-Base payment via EIP-3009.
  - `pollX402Authorization(authorizationId)` — poll until the user approves and the signed payload is ready.
  - `getX402Wallet()` / `getX402SpendingLimits()` — inspect the agent's wallet + per-agent limits.
  - Standalone `pollX402Authorization(apiUrl, token, id)` helper exported from `@bkey/sdk` for direct API use.
- **Agent payments (MPP / Stripe SPT)** — `authorizeMppPayment()` and `pollMppAuthorization()`.
- **Types** exported: `X402AuthorizeInput`, `X402AuthorizeResponse`, `X402PollResponse`, `X402SignedPayload`, `X402WalletInfo`, `SpendingLimit`, `MppAuthorizeInput`, `MppAuthorizeResponse`, `MppPollResponse`.
- **Shared poll defaults** — `POLL_INTERVAL_MS` and `DEFAULT_APPROVAL_TIMEOUT_MS` are now exported constants so `BKey.pollX402Authorization` / `pollMppAuthorization` and the standalone pollers can't drift apart.

### Changed

- `pollX402Authorization` + `pollMppAuthorization` default `timeoutMs` bumped **120_000 → 300_000** to match the CIBA approval request's 5-minute lifetime. Callers that want a shorter deadline can still pass `timeoutMs` explicitly.
- Consolidated three separate `export type { ... } from './types.js'` blocks in `index.ts` into one.

---

## `@bkey/cli` 0.2.0 — 2026-04-18

### Added

- **`bkey proxy`** now auto-detects the payment protocol on HTTP 402 responses:
  - `PAYMENT-REQUIRED` header → x402 flow (USDC on Base via EIP-3009).
  - `X-Payment-Required` header → MPP flow (Stripe Shared Payment Token).
  - Auto-approves within the agent's spending limit; otherwise pushes a biometric approval to the user's phone, then retries with the signed credential.
- **`setup-agent`** default scopes now include the protocol-neutral payment scopes: `payment:authorize`, `payment:address`, `payment:limits` — agents get x402 + MPP capability out of the box.
- **Typed response shapes** — x402 / MPP authorize paths in the proxy use `X402AuthorizeResponse` / `MppAuthorizeResponse` from `@bkey/sdk` (drops the previous `as any` cast; tsc catches backend drift now).

### Fixed

- **Payment-only proxy calls** (`bkey proxy GET <paid-url>` with no `{vault:...}` placeholders) now reach the 402 flow instead of exiting early.
- **CAIP-2 chain id parser** — `eip155:8453` correctly returns `8453`. The previous `/(\d+)/` regex returned `155` because it matched the namespace digits, which meant every x402 authorization from the proxy was requested for the wrong chain.
- **`--timeout`** is honored while polling x402 and MPP approvals (was hardcoded to 120s regardless of the flag).
- **MPP retry header** — the previous path used Stripe's form-field name `payment_method_data[shared_payment_granted_token]` as an HTTP header name, which isn't valid per RFC 7230 / WHATWG Fetch (brackets throw a `TypeError` before the request is sent). Replaced with a clean `X-Payment-Spt` header plus a `shared_payment_granted_token` JSON body field for body-carrying methods so whichever the merchant reads from wins.
- **Silent fall-through** — if the backend returns `pending_approval` with neither a usable credential nor an `authorizationId`, the proxy now errors loudly and exits 1 instead of returning success with no output.

### Internal

- Extracted `streamPaidResponse()` helper — the 4 previously copy-pasted fetch→content-type→stdout→exit blocks (x402 auto, x402 CIBA, MPP auto, MPP CIBA) now share one implementation.

---

## `bkey-sdk` (Python) 0.2.0 — 2026-04-18

### Added

- **`client.approve(message, user_did, scope=...)`** — one-call CIBA flow. Initiates the backchannel authorize, sends the push notification, polls until the user approves or denies, returns a `CIBAResult` with an EdDSA-signed JWT. This is the recommended integration path.

### Fixed

- **`initiate_approval()`** now sends the required `login_hint` (previously missing, causing every real-backend call to fail with a 400).
- **`approve()`** raises `ApprovalTimeoutError` on `expired` status and `ApprovalDeniedError` on missing-token results, instead of silently returning an unusable `CIBAResult`.
- **Timeout default** for `approve()` is now `expiry_seconds` instead of 120s, so polling won't stop while the phone prompt is still live.

### Breaking

- **`initiate_approval()` positional signature change**: the first positional argument is now `user_did` (was `scope`). The old signature never worked against the real backend (missing `login_hint`), so in practice no real-world caller shipped with it. A runtime guard catches the common upgrade mistake: if a scope-like string is passed where `user_did` is expected, the SDK raises `ValueError` with a clear migration message.

---

## `@bkey/node` 0.1.1 — unreleased

Published package is still 0.1.0.

### Changed

- **`jose` upgraded to 6.x** (from `~5.9.0`). v6 drops the Node `KeyObject`
  backend in favour of Web Crypto; this package only ever passed JWKs, so the
  verification path is unaffected. `createRemoteJWKSet(url, { cacheMaxAge })`,
  `createLocalJWKSet`, the `algorithms: ['EdDSA']` allowlist, `requiredClaims`,
  `clockTolerance`, and every `jose.errors` class mapped in `verify.ts` behave
  the same under v6. `jose` 6 declares no `engines`, so it imposes no floor
  of its own.
- **`engines.node` tightened from `">=20"` to `">=20.19.0"`** to match the
  floor the rest of the workspace declares. Every 20.x below 20.19 is an
  end-of-life patch release, so this rules out nothing anyone should be running.

### Internal

- **The JWKS test harness is typed against the exported `BKeyInlineJwks`.**
  Turning on the new `tsconfig.test.json` for this package surfaced 38
  pre-existing `TS2322`s in `src/verify.test.ts`: `makeKeys()` returned
  `Record<string, unknown>` and `jwksFor()` declared
  `{ keys: Array<Record<string, unknown>> }`, neither of which is assignable
  to the `jwks` option's public type. Nothing had compiled the file since its
  `exclude` was added, so the suite passed while asserting a shape it never
  typechecked. No test behaviour changed.

### Fixed

- **Default issuer corrected to `https://id.bkey.id`** (was `https://api.bkey.id`). Production access tokens are minted with `iss: https://id.bkey.id`, so `verifyToken()` with no `issuer` option rejected every production token. `verifyToken` and JWKS URL construction now share one exported `DEFAULT_ISSUER`; the default JWKS URL is `${DEFAULT_ISSUER}/oauth/jwks`. Passing the old `https://api.bkey.id` or `https://auth.bkey.id` values as `issuer` still fails the exact `iss` check (those hosts serve discovery declaring `id.bkey.id`), but `invalid_issuer` now hints to use `https://id.bkey.id`.

---

## Earlier releases

- `@bkey/sdk` 0.1.0, `@bkey/cli` 0.1.1, `@bkey/node` 0.1.0, `bkey-sdk` 0.1.0 — initial monorepo release.
