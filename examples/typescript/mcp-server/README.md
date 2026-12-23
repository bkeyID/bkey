# BKey-gated MCP server example

An [MCP](https://modelcontextprotocol.io) server that gates tool calls behind **real user consent** — specifically, a biometric approval pushed to the operator's phone via BKey CIBA.

Today, when an AI agent (Claude Desktop, Claude Code, Cursor, etc.) wants to invoke a sensitive tool, the client pops a dialog and the user clicks Allow. That click has no audit trail, no device binding, and no cryptographic proof the human actually consented — anyone with the agent open can approve anything.

This example shows how to replace that soft UI consent with a **signed, biometrically bound, replay-resistant** approval token:

```
agent calls deploy_to_production
  └─> MCP server calls bkey.approve("Deploy api-gateway@abc123 to prod")
        └─> push to operator's phone
              └─> operator approves with facial biometrics
                    └─> BKey returns EdDSA-signed CIBA token (sub, jti, scope)
                          └─> server verifies token with @bkey/node
                                └─> runs the actual deploy
```

Every tool call produces a signed, auditable attestation: who approved, when, for what action.

## What it exposes

The deploy gate:

| Tool | Arguments | Behavior |
|---|---|---|
| `deploy_to_production` | `service: string`, `ref: string` | Blocks until operator biometrically approves on phone; then runs a mock deploy and returns the verified approver DID + deployment ID. |

The deploy itself is a stub — replace `runDeploy()` in `src/index.ts` with your real pipeline call (GitHub Actions dispatch, `kubectl apply`, Terraform run, etc.).

### Document-signing tools

The server also exposes four tools built on `bkey.docSigning` (see [`src/doc-signing.ts`](./src/doc-signing.ts)):

| Tool | Arguments | Behavior |
|---|---|---|
| `send_document_for_signature` | `file_path`, `title`, `signers[]` (`email` or `did`, optional `name`), `expires_in_days?`, `sequential?` | Uploads a local PDF and asks each signer to sign on their own phone. Returns once sent, not once signed. |
| `get_signature_request` | `envelope_id` | Status of the request and of each signer. Read-only. |
| `list_signature_requests` | `status?`, `limit?` | Your requests, newest first. Read-only. |
| `void_signature_request` | `envelope_id`, `reason` | Cancels a request that is not completed. |

The agent never signs a document and cannot sign for anyone: signing happens on each signer's phone.

Sending and voiding reach other people, so both use the gate this example is about: the operator approves on their phone (`bkey.approve` → `verifyToken`) before anything is sent. The prompt starts with the recipients, before anything the agent chose, and always names every one: invisible and text-reordering characters and double quotes are removed from the title, file name and reason (an address containing any is refused), a long title is shortened to make room, and if the recipients still do not fit in the prompt's 500 characters the send is refused rather than shown in part. It also names the file by SHA-256 and size, in short in the message and in full in the approval's `actionDetails` (`resource`, `recipient`). The tools are also annotated for MCP clients (`readOnlyHint`, `destructiveHint`, `openWorldHint`).

| Variable | Default | Meaning |
|---|---|---|
| `BKEY_DOCSIGN_APPROVAL` | `on` | `off` lets the agent send and void without asking the operator. |
| `BKEY_DOCSIGN_APPROVAL_SCOPE` | `approve:action` | Scope requested and verified for that approval. |
| `BKEY_DOCSIGN_DIR` | unset | When set, only PDFs inside this directory can be sent. |

`send_document_for_signature` only reads files that end in `.pdf`, start like a PDF, and are at most 15 MB. The file is opened once; the size, directory and content checks, the hash the operator approves, and the upload all use that one read. Run the tests with `npm test`.

## The pattern works for any sensitive action

`deploy_to_production` is one concrete example. The three-line pattern at the heart of it — `approve(...)` → `verifyToken(...)` → run the action — is the universal BKey primitive. Use it anywhere you need cryptographic proof of human consent:

| Tool you're writing | Scope | Binding message | Action details |
|---|---|---|---|
| `refund_customer` | `approve:payment` | `"Refund $29.99 to customer@example.com"` | `{ type, amount, currency, recipient }` |
| `drop_table` | `approve:action` | `"Drop users_archive (irreversible)"` | `{ type: 'db', resource: 'users_archive' }` |
| `grant_admin_role` | `approve:action` | `"Grant admin to alice@corp"` | `{ type: 'admin', recipient: 'alice@corp' }` |
| `rotate_api_key` | `approve:action` | `"Rotate prod Stripe key"` | `{ type, resource: 'stripe_prod' }` |
| `approve_checkout` | `approve:payment` | `"Pay $9.99 at Example Store"` | `{ type, amount, currency }` |

In every case the code is the same shape:

```typescript
const approval = await bkey.approve(bindingMessage, {
  scope: 'approve:<action>',
  actionDetails,
  expirySeconds: 300,
});
if (!approval.approved) return denied();

const claims = await verifyToken(approval.accessToken, {
  issuer: BKEY_ISSUER,
  scope: 'approve:<action>',
});

await runAction({ approvedBy: claims.sub, jti: claims.jti });
```

One scope per action. One JTI per approval. Replay-resistant by default.

## Setup

This example installs `@bkey/sdk` and `@bkey/node` straight from npm — it's a standalone package you can copy out of the monorepo unchanged. The document-signing tools need `@bkey/sdk` 0.3.0 or later: with an older SDK the server starts, logs that they are off, and offers only `deploy_to_production`. Once 0.3.0 is on npm, `npm install @bkey/sdk@latest` turns them on.

```bash
cd examples/typescript/mcp-server
npm install
npm run build
```

Create a `.env` file next to `package.json` (copy from `.env.example`) and fill in:

| Variable | Where to get it |
|---|---|
| `BKEY_CLIENT_ID` / `BKEY_CLIENT_SECRET` | Register an **agent client** at [bkey.id](https://bkey.id) (agent clients use the `client_credentials` grant). |
| `BKEY_USER_DID` | The user who will get the approval push. In the BKey mobile app: Settings → Developer → Copy DID. |
| `BKEY_APPROVAL_SCOPE` | The scope this server requests and verifies (default `approve:deploy`). Keep tight — one scope per sensitive action. |

## Using it with Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "bkey-deploy-gate": {
      "command": "node",
      "args": ["/absolute/path/to/examples/typescript/mcp-server/dist/index.js"],
      "env": {
        "BKEY_API_URL": "https://api.bkey.id",
        "BKEY_CLIENT_ID": "your-agent-client-id",
        "BKEY_CLIENT_SECRET": "your-agent-client-secret",
        "BKEY_USER_DID": "did:bkey:...",
        "BKEY_APPROVAL_SCOPE": "approve:deploy"
      }
    }
  }
}
```

Restart Claude Desktop. The `deploy_to_production` tool shows up in the tool list; invoking it fires a push to your phone.

## Using it with Claude Code

```bash
claude mcp add bkey-deploy-gate \
  --command node \
  --args /absolute/path/to/examples/typescript/mcp-server/dist/index.js \
  --env BKEY_CLIENT_ID=...,BKEY_CLIENT_SECRET=...,BKEY_USER_DID=did:bkey:...
```

## How the verification works

The server does **two** checks before trusting the approval:

1. `bkey.approve()` returns `{ approved: true, accessToken }` — this tells you the CIBA flow completed without an error.
2. `verifyToken(accessToken, { issuer, scope })` — this is the one that actually matters. It:
   - Fetches BKey's JWKS and verifies the EdDSA signature (pinned algorithm — no HS256 confusion, no `alg: none`).
   - Checks `iss`, `exp`, `iat`, required claims.
   - Requires the exact `scope` you're gating on.
   - Returns typed, null-prototype claims.

Skipping step 2 and just trusting the boolean is the biggest mistake you can make. **Always verify the token.**

## Extending this

- **Scope per action.** One tool → one scope. `approve:deploy` for deploys, `approve:refund` for refunds, `approve:db:drop` for schema changes. Scopes appear on the user's phone and in audit logs.
- **Bind to action details.** `actionDetails` (set in `bkey.approve()`) shows the user *exactly* what they're approving. Include the amount, target, recipient — anything the user needs to decide safely.
- **Use `jti` for replay protection.** Every BKey approval token has a unique `jti`. Record it server-side and reject replays.
- **Multi-user.** This example hardcodes one `BKEY_USER_DID`. For a shared MCP server, resolve the DID from the tool's context (e.g., the agent's authenticated session, a mapping table, or an OAuth flow on first use).

## References

- [@bkey/sdk on npm](https://www.npmjs.com/package/@bkey/sdk) — `bkey.approve()` source of truth
- [@bkey/node on npm](https://www.npmjs.com/package/@bkey/node) — token verification
- [Model Context Protocol spec](https://modelcontextprotocol.io/specification)
- [CIBA (RFC 8958 / OpenID)](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
