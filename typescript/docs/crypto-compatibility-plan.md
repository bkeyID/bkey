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
| [CLI vault access](../packages/cli/src/commands/proxy.ts) | The CLI sends a separate ephemeral X25519 public key for the access request. The response starts with the phone's ephemeral public key, followed by the IV, GCM tag and ciphertext. The response has no version byte. The CLI chooses how to read it from the request path. |
| [TypeScript transport](../packages/sdk/src/client.ts) | The client gets the vault public key from `/v1/vault/keys`. It submits and polls store and access requests through the existing `/v1` endpoints. The POST and status contracts carry encrypted values. The CLI handles their cryptographic formats. |
| [Node token verifier](../packages/node/src/verify.ts) | `verifyToken` allows only EdDSA and checks the configured issuer, required claims, expiry, and configured audience and scope. The token length limit is 8,192 characters. Inline [JWKS validation](../packages/node/src/jwks.ts) requires Ed25519 public keys. Remote keys use the configured JWKS URL or the issuer's `/oauth/jwks`. |
| [Auth.js provider](../packages/login/src/authjs.ts) | The provider requests EdDSA ID tokens and keeps PKCE, nonce and state checks. It selects the endpoint auth method according to whether the client has a secret. |

The [CLI package](../packages/cli/package.json) declares Node 22.12+.
The [SDK](../packages/sdk/package.json), [Node verifier](../packages/node/package.json)
and [login package](../packages/login/package.json) declare Node 20.19+.
The current [TypeScript CI](../../.github/workflows/ci.yml) runs Node 22 and
24. Record the released client versions and actual runtime support before
selecting a library. Run the transition tests on both CI runtimes. Treat the
declared Node 20 floor and its lack of current CI as a release decision.

## Vault proposal

1. Agree on exact request and envelope versions, suite, recipient key
   identifier, public-key and ciphertext sizes, and authenticated context with
   the backend and mobile owners. Reuse their selected profile and vectors.
   Keep the legacy store and access formats available through their current
   contract during the rollout.
2. Ship version-aware readers before sending the new version. Add typed SDK
   transport for the agreed fields without changing existing method results.
   The client chooses the decoder using the authenticated request protocol.
   A byte in the legacy access public key cannot identify a format.
3. Read a fresh authenticated capability and minimum policy for the exact
   recipient and flow before a new write. A peer can use the existing
   format only when both sides allow it. An unsupported required format, a
   stale response, or a failed new-format verification stops the operation.
   Never retry under the old format after selecting a new required suite.
4. Keep the proxy's approved value in memory for the requested downstream
   call. Keep ciphertext and plaintext out of CLI logs and test artifacts.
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
| Released CLI and legacy service | Store a synthetic value and request access through the CLI. A controlled destination receives the approved value once. Denial and expiry do not use the value. |
| Candidate CLI and compatible service | Store and use the value with the agreed suite. Compare the emitted envelope and decrypted result against the shared fixtures. Verify a legacy-only peer still works while policy allows it. |
| Refusal | Reject an unknown envelope or key, a mismatched request, a modified ciphertext, and a legacy substitution after selecting the required new format. The CLI does not forward the value or retry with an older suite. |
| Tokens with the legacy and candidate issuer | Node and Auth.js accept supported tokens and preserve their issuer, key and claim checks. Reject a modified token, unsupported algorithm or key, and a valid token from an unexpected issuer or audience. Include a signing key rotation within the agreed overlap. |

Attach a redacted result file to #169 with the commands, commit and package
versions, runtime, client and service build IDs, fixture digests, and
per-case results. This planning change supplies the contract and test
requirements. The new-format run depends on service-owner agreement and a
compatible staging implementation.
