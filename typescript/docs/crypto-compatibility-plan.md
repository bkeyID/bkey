# CLI and SDK cryptographic compatibility plan

[Issue #169](https://github.com/bkeyID/bkey/issues/169) tracks this proposal.
The current behavior below comes from SDK commit `09e54ff`.
Review vault changes with Tim Harsch and Fabian Baier in
[backend #937](https://github.com/bkeyID/bkey-id-backend/issues/937),
[Flutter #772](https://github.com/bkeyID/bkey-id-mobile/issues/772) and
[Apple #374](https://github.com/bkeyID/bshield-ios/issues/374). Token verification
uses a separate issuer agreement. Tim Harsch owns backend coordination and
runtime support decisions. Fabian Baier owns mobile coordination.

## Current client contracts

| Client path | Current contract |
| --- | --- |
| [CLI vault store](../packages/cli/src/lib/vault-e2ee.ts) | `bkey vault store` and the CLI client-secret storage flow use the same writer. It fetches a 32-byte X25519 phone public key and creates a standard-base64 envelope. The bytes are `0x02 ‖ ephemeral public key (32) ‖ IV (12) ‖ GCM tag (16) ‖ ciphertext`. The AES-256-GCM key comes from SHA-256 of the X25519 shared secret. |
| CLI vault access | [Proxy](../packages/cli/src/commands/proxy.ts) and [wrap](../packages/cli/src/commands/wrap.ts) have separate readers. Each sends an ephemeral X25519 public key. The unversioned standard-base64 response contains `phone ephemeral public key (32) ‖ IV (12) ‖ GCM tag (16) ‖ ciphertext`. Both use SHA-256 of the X25519 shared secret as the AES-256-GCM key, with no additional authenticated data. |
| Shared store encoding | Desktop vault store, the source-only [credential import lane](https://github.com/bkeyID/bkey-id-backend/blob/351a7a30714f8870964f4e1c718d770eb0918f33/docs/specs/desktop-vault-import-v1.md#L3-L7) and approval sealed asks also use the v2 transit envelope. They retain their existing formats until their owners migrate them. [Desktop vault store contract](https://github.com/bkeyID/bkey-id-backend/blob/351a7a30714f8870964f4e1c718d770eb0918f33/docs/specs/desktop-vault-store-v1.md#L398-L409) · [Sealed ask validator](https://github.com/bkeyID/bkey-id-backend/blob/351a7a30714f8870964f4e1c718d770eb0918f33/src/modules/approvals/validators/action-data.schema.ts#L1851-L1870) |
| [TypeScript transport](../packages/sdk/src/client.ts) | The client gets the vault public key from `/v1/vault/keys`. It submits and polls store and access requests through the existing `/v1` endpoints. The store POST carries ciphertext. Store status returns status and metadata, and only the phone detail endpoint returns the store payload. Access status can return ciphertext after approval. The CLI handles the applicable cryptographic formats. |
| [Node token verifier](../packages/node/src/verify.ts) | `verifyToken` allows only EdDSA and checks the configured issuer, required claims, expiry, and configured audience and scope. The token length limit is 8,192 characters. Inline [JWKS validation](../packages/node/src/jwks.ts) requires Ed25519 public keys. Remote keys use the configured JWKS URL or the issuer's `/oauth/jwks`. That path enforces the EdDSA algorithm at verification and has no explicit Ed25519 curve restriction. Pin the expected key type when extending remote verification. |
| [Auth.js provider](../packages/login/src/authjs.ts) | The provider requests EdDSA ID tokens and keeps PKCE, nonce and state checks. It selects the endpoint auth method according to whether the client has a secret. The framework-independent [login callback](../packages/login/src/client.ts) also allows only EdDSA. |

The [CLI package](../packages/cli/package.json) declares Node 22.12+.
The [SDK](../packages/sdk/package.json), [Node verifier](../packages/node/package.json)
and [login package](../packages/login/package.json) declare Node 20.19+.
The current [TypeScript CI](../../.github/workflows/ci.yml) runs Node 22 and
24. Record released client versions before selecting a library. Run the
transition tests on both CI runtimes. Any affected package that still
promises Node 20.19 support must pass compatibility tests on that minimum.
If the implementation cannot support it, review the runtime change with Tim
Harsch and update the package engines and public support docs before release.

## Vault proposal

1. Agree on exact request and envelope versions, suite, recipient key
   identifier, public-key and ciphertext sizes, and authenticated context with
   the backend and mobile owners. Reuse their selected profile and vectors.
   Keep the legacy store and access formats available through their current
   contract during the rollout.
2. Ship backend validators and relay support, the Flutter and BShield iOS
   versioned parsers, and both CLI readers before enabling new writes. The legacy backend caps
   `ephemeralPublicKey` at 256 characters and each encrypted store or access
   value at 65,536 characters. The
   [Flutter store parser](https://github.com/bkeyID/bkey-id-mobile/blob/0161870a4d3f21cd9d6284a7479ec18b3d1eb348/lib/models/desktop_vault_store_models.dart#L311-L329)
   and [BShield iOS mail-sync parser](https://github.com/bkeyID/bshield-ios/blob/5f5a408990f2b645239537ce111e882e5f886161/Packages/BKeyLanes/Sources/BKeyLanes/DesktopMailSync.swift#L121-L129)
   both require `0x02` for their v2 envelope.
   Define separate versioned request schemas with suite-specific bounds.
   Reject unknown format fields, unsupported versions and oversized input
   on the new endpoint.
   Preserve legacy SDK return values and the current decoder for each legacy
   route. A new field in the current access body can be stripped by the
   backend. Use an explicit versioned endpoint for the new exchange.
3. Agree on authenticated version selection with backend and mobile. Today
   the backend checks a phone approval signature over the challenge, item
   name, purpose and requester public key. It carries no protocol version,
   and the response encryption has no additional authenticated data. For the
   new path, bind the version, suite, request ID, peer key ID and requester
   public key to the phone's signed approval and authenticated encryption
   context. The phone checks the signed request from the paired CLI. The
   CLI verifies the relayed approval against the pinned phone key and
   checks that the encryption context matches its request before using
   the value. The backend may check both signatures as an additional guard.
4. Roll out backend policy before requiring it. Ship readers in legacy mode
   for older origins during the compatibility phase. The authenticated CLI
   release sets the default by vault-service origin. Legacy mode for a custom
   origin requires explicit configuration. Keep the origin in legacy mode until
   Flutter and BShield iOS have both
   shipped pairing and the service enforces minimum versions that support it.
   Verify that supported users on that origin can install those versions
   before enabling the pairing requirement. Until then, defer account cutover
   and keep store, proxy and wrap available through the existing routes, even
   on a fresh CLI install. Once the origin requires protected mode, missing
   state on a new install sends the user to pairing. Enable the
   protected origin policy in an authenticated release before allowing
   protected account cutover on that origin. The origin policy and highest
   minimum for a protected pair survive in trusted client state. On reinstall,
   pair again with an authorized phone. Refuse signed policy below the protected
   origin floor even with no saved pair. Never infer legacy policy from an HTTP
   error, a missing peer statement or a failed signature.
5. Apply this minimum to the CLI vault store and access routes at both
   endpoints. For a protected account, the phone refuses legacy CLI requests
   and the backend returns an upgrade-and-pair error. Desktop store, credential
   import and sealed asks keep their own route policies and v2 parsers. Bind
   each approval to its operation so those routes cannot fulfill a CLI request.
   Confirm that released
   `bkey proxy`, `bkey wrap` and `bkey vault store` show actionable guidance.
   Keep legacy routes only for eligible accounts during the transition.
   Retire them once supported clients can perform each operation on the new
   routes and the documented support window closes.
6. Keep approved plaintext in memory for the requested downstream call or
   child process. Keep ciphertext and plaintext out of CLI logs and test artifacts.
   Preserve denial and expiry behavior. A retry starts a new approved request
   when the service cannot safely repeat the original one.

## Vault trust during the transition

The existing routes trust public keys obtained from the service. Legacy mode
retains that trust model. It has no protection against policy or key replacement
by a compromised relay. For the new mode, propose direct pairing with an
already enrolled phone. Compare a code on both devices that binds the two
signing keys, the vault service origin and recipient DID to this pairing.
The user verifies the code directly on both devices. A backend-delivered
code alone cannot establish trust. Each device pins the other device's key.

On the new routes, the CLI challenges the phone with a fresh nonce and verifies
its signed response with the pinned key. The response binds the nonce, origin,
recipient, device, key generation, permitted suites, minimum per operation and
current vault encryption key. The CLI verifies that binding before it encrypts
store data. The phone verifies the paired CLI's signature before processing
store or access. For store, bind the protected envelope to the signed request.
For access, verify the requested suite and ephemeral key before encrypting
the response. Backend responses can carry the signed statements but cannot give
permission to lower either client's minimum. Both clients refuse older policy
and unsigned key replacements. Verify key rotation with the existing trusted
binding or repeat the direct pairing after recovery. Keep the protected minimum
through rotation and re-enrollment. Before cutover, require every authorized
phone to commit the new account minimum to durable local state and return a
signed acknowledgement. Verify these acknowledgements against the trusted
enrollment keys. A relay-provided device list alone cannot establish that every
authorized device has acknowledged. If enrollment or policy cannot be verified,
defer cutover or revoke unconfirmed devices and rotate the affected keys. An offline
phone has to confirm the minimum before it can remain authorized. If the paired phone is unavailable,
the operation waits. The backend cannot pick a different phone or recover the
pin.

The Python SDK's [current vault methods](../../python/bkey/client.py) have no
client-side vault encryption. Track its support or explicit exclusion before
requiring the new format. Update the [encryption guide](../../docs/guides/encryption.mdx),
[OpenAPI description](../../docs/openapi.json) and [BKey integration skill](../../skills/bkey/SKILL.md)
with the released protocol and legacy limitations.

## Token signature compatibility

Keep EdDSA as the signing contract for current SDK and Auth.js clients. For
a future issuer change, agree on the exact issuer, token type, trusted key
source, key type and algorithm combinations, and overlapping verification
period. Pin the allowlist by issuer and token type. Select the trusted key
before accepting claims. Preserve issuer, audience, scope, expiry and Auth.js
callback checks. Never use a token's header or a discovery response by itself
to expand the local policy.

Test both the inline and remote key paths. Check key rotation, cache refresh
and stale metadata with a known issuer. Measure the token size against the
8,192-character bound, Auth.js session handling and maximum headers in the
supported server stacks. A new signing policy needs deliberate opt-in and a
compatible package release before the issuer signs with it.

### Check Node signing key rotation

From `typescript/`, run the built verifier against a temporary local issuer.

```sh
pnpm install --frozen-lockfile
pnpm --filter @bkey/node build
mkdir -p test-results
node packages/node/e2e/issuer-rotation.mjs > test-results/node-issuer.json
```

Use the report only on exit 0. CI saves it as `node-issuer-22` and
`node-issuer-24`. Each run uses fresh test keys. It checks default cache reuse,
then sets the cache lifetime to zero to check both Ed25519 keys during overlap
and refusal of the retired key after refresh. A separate two-second cache keeps
the original key until expiry. The next check must fetch the new key set and
refuse the retired key. The replacement key must work. Both inline and remote
checks reject a changed signature, an unexpected issuer or audience, and an
unsupported algorithm. Login integrations and future signature formats still
need separate checks.

## Repeatable compatibility run

Use built packages and the normal CLI commands against an isolated backend
and a compatible phone test build or a synthetic peer approved by Tim Harsch and Fabian Baier.
Use a local OIDC issuer with test keys for the independent token cases. Start
each run with disposable accounts and a fresh key cache or record which cases
reuse it.

| Case | Required result |
| --- | --- |
| Released CLI and legacy service | Store a synthetic value and request access through both `bkey proxy` and `bkey wrap`. Check approved use at a controlled destination and in a child process. Denial and expiry do not use the value. |
| Reader-first rollout | A candidate build in legacy mode works with today's backend through store, proxy and wrap. The same build works in the explicit legacy configuration until the authenticated release enables protected mode for that service origin. Missing policy after that point prompts pairing or stops the operation. |
| Candidate CLI and compatible service | Store and use the value with the agreed suite. Compare the emitted envelope and decrypted result against the shared fixtures. Before the origin cutover, use a fresh CLI install to test store, proxy and wrap with each phone app on a released build that cannot pair. After cutover, verify both supported apps can pair, including for previously unmigrated accounts. Verify a below-minimum app receives upgrade guidance. |
| Other v2 operations | After CLI cutover, complete Desktop store, credential import (when enabled) and a sealed ask. Verify none can complete a pending CLI operation. |
| SDK transport | Call the built SDK directly against both service versions. Assert that legacy responses keep their existing shapes and that candidate capability and envelope fields reach the caller through the versioned methods. |
| Refusal | Reject missing, stripped or stale policy, unknown format fields, oversized input, an unknown envelope or key, a mismatched request or signed selection, a modified ciphertext, and a legacy substitution after selecting the required new format. A fresh or reinstalled CLI obtains the same minimum through direct pairing. The phone refuses a legacy request for a protected account even if the relay forwards it. A released CLI sees upgrade-and-pair guidance. The CLI does not forward the value or retry with an older suite. |
| Relay trust | With a synthetic relay, substitute a phone encryption key and a backend-issued legacy permission after both first pairing and CLI reinstall. Reject both before storing plaintext or producing an approved access response. Verify that a stale phone-signed policy and a request without the paired CLI signature fail. Keep an authorized phone offline during cutover and verify the cutover waits for its signed acknowledgement or revocation and key rotation. Reinstall the CLI and verify it refuses a signed reply below its protected origin floor without cached policy. |
| Tokens with the legacy and candidate issuer | Node, Auth.js and the framework-independent login callback accept supported tokens and preserve their issuer, key and claim checks. Reject a modified token, unsupported algorithm or key, and a valid token from an unexpected issuer or audience. Include a signing key rotation within the agreed overlap. |

Attach a redacted result file to #169 with the commands, commit and package
versions, runtime, client and service build IDs, fixture digests, and
per-case results. This planning change supplies the contract and test
requirements. The new-format run depends on agreement with Tim Harsch and Fabian Baier and a
compatible staging implementation.
