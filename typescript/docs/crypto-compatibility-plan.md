# CLI and SDK cryptographic compatibility plan

[Issue #169](https://github.com/bkeyID/bkey/issues/169) tracks this proposal.
The current behavior below comes from SDK commit `09e54ff`.
Review vault changes with the service owners in
[backend #937](https://github.com/bkeyID/bkey-id-backend/issues/937),
[Flutter #772](https://github.com/bkeyID/bkey-id-mobile/issues/772) and
[Apple #374](https://github.com/bkeyID/bshield-ios/issues/374). Token verification
uses a separate issuer agreement.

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
If the implementation cannot support it, obtain approval for the runtime
change and update the package engines and public support docs before release.

## Vault proposal

1. Agree on exact request and envelope versions, suite, recipient key
   identifier, public-key and ciphertext sizes, and authenticated context with
   the backend and mobile owners. Reuse their selected profile and vectors.
   Keep the legacy store and access formats available through their current
   contract during the rollout.
2. Ship backend validators and relay support, the phone's versioned parser,
   and both CLI readers before enabling new writes. The legacy backend caps
   `ephemeralPublicKey` at 256 characters and each encrypted store or access
   value at 65,536 characters. The phone's v2 store parser requires `0x02`.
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
   context. The backend verifies the signed binding and relays the approved
   selection. The CLI checks the selection against the versioned request and
   verifies the encryption context before it uses any value.
4. Roll out authenticated policy in the backend before any client requires
   it. Backfill an explicit legacy-permitted policy by recipient and flow.
   A CLI can ship readers in legacy mode before this rollout. Keep the new
   negotiation behind a rollout setting for the configured vault service
   origin until that service
   serves it. After that setting enables negotiation, a missing, stale or
   unsupported policy stops the operation. A fresh or reinstalled CLI reads
   the existing minimum from the service. Never select the legacy path in
   response to a failed lookup or a failed new-format verification.
5. Keep approved plaintext in memory for the requested downstream call or
   child process. Keep ciphertext and plaintext out of CLI logs and test artifacts.
   Preserve denial and expiry behavior. A retry starts a new approved request
   when the service cannot safely repeat the original one.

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

## Repeatable compatibility run

Use built packages and the normal CLI commands against an isolated backend
and a compatible phone test build or a service-owner-approved synthetic peer.
Use a local OIDC issuer with test keys for the independent token cases. Start
each run with disposable accounts and a fresh key cache or record which cases
reuse it.

| Case | Required result |
| --- | --- |
| Released CLI and legacy service | Store a synthetic value and request access through both `bkey proxy` and `bkey wrap`. Check approved use at a controlled destination and in a child process. Denial and expiry do not use the value. |
| Reader-first rollout | A candidate build in legacy mode works with today's backend through store, proxy and wrap. The same build receives explicit legacy policy from an upgraded backend before it enables negotiated writes. |
| Candidate CLI and compatible service | Store and use the value with the agreed suite. Compare the emitted envelope and decrypted result against the shared fixtures. Verify a legacy-only peer still works while policy allows it. |
| SDK transport | Call the built SDK directly against both service versions. Assert that legacy responses keep their existing shapes and that candidate capability and envelope fields reach the caller through the versioned methods. |
| Refusal | Reject missing, stripped or stale policy, unknown format fields, oversized input, an unknown envelope or key, a mismatched request or signed selection, a modified ciphertext, and a legacy substitution after selecting the required new format. A fresh or reinstalled CLI honors the same minimum. The CLI does not forward the value or retry with an older suite. |
| Tokens with the legacy and candidate issuer | Node, Auth.js and the framework-independent login callback accept supported tokens and preserve their issuer, key and claim checks. Reject a modified token, unsupported algorithm or key, and a valid token from an unexpected issuer or audience. Include a signing key rotation within the agreed overlap. |

Attach a redacted result file to #169 with the commands, commit and package
versions, runtime, client and service build IDs, fixture digests, and
per-case results. This planning change supplies the contract and test
requirements. The new-format run depends on service-owner agreement and a
compatible staging implementation.
