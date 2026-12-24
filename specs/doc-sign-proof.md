# The proof in a BKey-signed PDF

How to check a document signed through BKey from the PDF alone, written so
that someone with no BKey code can build the checker again.
[`@bkey/doc-verify`](../typescript/packages/doc-verify) is one implementation
of this page.

**Status.** This page describes proof versions 2 and 3 as the BKey server
writes them in `bkey-id-backend` at commit `523edbf0` (its pull requests 1071,
1102 and 1106, not yet on that repository's default branch when this was
written). The server has no separate specification of the proof: its code and
its test vectors are the source, and this page is written from them. Where the
bkey.id check page and the server disagree, both rules are given.

## 1. Where the proof is

A completed PDF has one attached file named `bkey-sign-proof.json`: an entry in
the catalog's `/Names /EmbeddedFiles` name tree whose file specification has
`/F` (and `/UF`) `bkey-sign-proof.json`. Its content is UTF-8 JSON.

The server writes the PDF with compressed object streams and a cross-reference
stream, so a reader must handle both, and FlateDecode.

A file with more than one attachment that could be the proof (by tree key or
by file name) should be refused: readers differ in which they pick.

## 2. The proof

```json
{
  "type": "BKeySignProof",
  "version": 2,
  "documentHash": "<64 hex: SHA-256 of the document before signing>",
  "signingRequestBundleId": "<the envelope's id>",
  "created": "<ISO time>",
  "verificationUrl": "https://bkey.id/verify/doc/<envelope id>",
  "signers": [ { "...one entry per signer..." } ],
  "signatures": [ { "...one entry per stamp on a page..." } ]
}
```

- `version` is `2`, or `3` when at least one signer filled in fields. A proof
  with no `version` is from before version 2: it holds no signature that can
  be checked. Treat any other version as unknown, never as a pass.
- **`documentHash` is the SHA-256 of the bytes of the PDF as it was uploaded,
  before any stamp.** Stamping rewrites the file, so the signed PDF has
  another hash, and the original bytes are not inside it. The signed PDF alone
  cannot be tied to `documentHash`; the original file can.
- `signatures` repeats each signature once per stamp. Nothing below reads it.

### A signer who signed with their own key

```json
{
  "assurance": "device_key",
  "signerId": "<the signer's row id in the envelope>",
  "signerDid": "did:bkey:z6Mk...",
  "verificationMethod": "did:bkey:z6Mk...#key-0",
  "signatureType": "Ed25519Signature2020",
  "signatureValue": "<base64>",
  "signedMessage": "<the text the signer's phone signed>",
  "payload": { "...the signing request..." },
  "publicKeyMultibase": "z6Mk...",
  "signedAt": "<ISO time>"
}
```

`assurance` may be absent in a version 2 proof written before email-link
signing existed; read that as `device_key`. `publicKeyMultibase` may be `null`
for an old signature whose key was not kept: such a signer cannot be checked
from the file.

### A signer who signed from an email link

```json
{
  "assurance": "email_link",
  "signerId": "<row id>",
  "signerDid": null,
  "signerEmail": "<address; may be absent>",
  "typedName": "<the name they typed>",
  "attestationJws": "<compact JWS>",
  "verificationKeyUrl": "https://api.bkey.id/v1/approvals/server-jwks.json",
  "signedAt": "<ISO time>"
}
```

This signer has no key. `attestationJws` is BKey's own signed record that
someone with access to that mailbox typed that name and agreed.

## 3. Checking a signer who has a key

All of these must hold. The server's rule is `checkProofSigner` in
`src/modules/doc-signing/verify.ts`.

1. `signerDid`, `verificationMethod`, `signatureValue` and `signedMessage` are
   strings, and `publicKeyMultibase` is a string.
2. Split `signedMessage` on `\n`. The second line is exactly `signerDid`. One
   line is exactly `Transaction: doc_signing`. `verificationMethod` starts
   with `signerDid` followed by `#`.
3. One line is exactly `Payload Hash: <h>`, where `<h>` is the lower-case hex
   SHA-256 of the canonical JSON (section 6) of `payload`.
4. `payload.signingRequestBundleId` equals the proof's
   `signingRequestBundleId`, and `payload.documentHash` equals the proof's
   `documentHash`.
5. `signatureValue`, base64-decoded, verifies over the UTF-8 bytes of
   `signedMessage` with the key (section 5).
6. The field values hold (section 7).

The signed text is built by the server like this (`src/modules/signing/message.ts`),
with line breaks in the three free-text values replaced by spaces:

```text
<requester name> requests your signature:
<signer DID>

<display text>

Transaction: doc_signing
Requester: <requester name>
Challenge: <hex>
Payload Hash: <hex>
Issued At: <ISO time>
Expiration Time: <ISO time>
```

`payload` holds, among other members, `signingRequestBundleId`,
`documentHash`, `placements`, and for a signer with fields, `fields` and
`fieldValuesHash`.

## 4. Whose key it is

Step 5 shows that the holder of `publicKeyMultibase` signed. It does not show
that the key belongs to `signerDid`: anyone can write a proof that names
somebody else's DID beside their own key. The server does not check this from
the proof (it recorded the key itself when it accepted the signature), so a
checker that does not take BKey's word must:

- **Offline.** A BKey DID is `did:bkey:` followed by the multibase of the
  account's first key. If `signerDid` is `did:bkey:<publicKeyMultibase>` (or
  `did:key:<publicKeyMultibase>`), the key is the one the DID is named after,
  and nothing more is needed.
- **Otherwise** (the signer has replaced their key since the account was
  made), resolve the DID: `GET https://api.bkey.id/v1/did/<did>` returns a DID
  document. The key belongs to the DID if `verificationMethod[]` has an entry
  whose `id` is the proof's `verificationMethod` and whose
  `publicKeyMultibase` is the proof's, with no `revokedAt`, and
  `assertionMethod[]` contains that id. This takes BKey's word for the
  binding. If the document no longer lists the key, the signer cannot be
  confirmed; that is not evidence of forgery, and not a pass.

## 5. Keys and signatures

`publicKeyMultibase` is `z` followed by base58btc (Bitcoin alphabet) of a
two-byte multicodec prefix and the key:

| Prefix | Key | Signature |
| --- | --- | --- |
| `ed 01` | Ed25519, 32 bytes | 64 bytes over the message, verified strictly as RFC 8032 says (the server does not use the looser ZIP-215 rule) |
| `e7 01` | secp256k1, 33 bytes compressed | ECDSA over SHA-256 of the message, 64 bytes `r \|\| s`; a 65th byte is ignored; high `s` is accepted |

`ec 01` is an X25519 key and never signs. The server decodes `signatureValue`
with a lenient base64 reader (either alphabet, padding optional).

## 6. Canonical JSON

RFC 8785 (JCS): object members sorted by key (by UTF-16 code unit), arrays in
order, no white space, strings and numbers as ECMAScript's `JSON.stringify`
writes them. Hash the UTF-8 bytes. The server refuses non-finite numbers and
integers beyond 2^53 - 1.

## 7. Field values (version 3)

A signer who filled in fields has, in their entry:

```json
{
  "fieldValuesHash": "<64 hex>",
  "fieldValuesSalt": "<43 base64url characters>",
  "fields": [
    { "id": "<uuid>", "type": "text", "label": "Company", "value": "Acme",
      "page": 1, "x": 0.1, "y": 0.2, "w": 0.3, "h": 0.04 }
  ]
}
```

`type` is `text` (value: a string or `null`) or `checkbox` (value: `true`,
`false` or `null`). `truncated: true` may be present when the page does not
show the whole value; `value` is always whole.

The hash is the lower-case hex SHA-256 of the canonical JSON of

```json
{ "v": 2, "signerId": "<signerId>", "salt": "<fieldValuesSalt>",
  "fields": [ { "id": "...", "type": "...", "label": "...", "value": "..." } ] }
```

with `fields` sorted by `id` (by UTF-16 code unit) and holding only those four
members. The salt is hashed as the string it is; it is never decoded. `v: 2`
is the only version. Test vectors:
[`doc-signing-field-values-hash-v2.json`](../typescript/packages/doc-verify/test/fixtures/doc-signing-field-values-hash-v2.json),
a byte-for-byte copy of the server's (`SOURCE.json` beside it says where from).

The values hold when (`proofFieldValuesHold` in the server's `verify.ts`):

- **the signer signed no hash** (`payload.fieldValuesHash` absent): the entry
  has no `fields`, `fieldValuesHash` or `fieldValuesSalt`, and `payload.fields`
  is absent or empty;
- **the signer signed a hash**: the entry's `fieldValuesHash` equals it; the
  salt is a non-empty string; no two fields share an `id`; the hash computed
  as above equals it; and the entry's fields are exactly the ones
  `payload.fields` names (same count, and for each the same `id`, `type` and
  `label`), with every field the payload marks `required` filled in (a
  checkbox `true`, a text value not empty).

For an email-link signer the signed hash is the `fieldValuesHash` in the
attestation's payload, and there is no `payload.fields` to compare with.

### Where the check page and the server differ

The bkey.id check page (`bkey-landing` `src/lib/document-proof.ts`, pull
request 154) checks field values only; it leaves signatures to the server. On
the same proof the two can answer differently:

| Case | Server (`verify.ts`) | Check page (`document-proof.ts`) |
| --- | --- | --- |
| A checkbox whose value is a string, or a text field whose value is a boolean | Accepted if the hash matches | Refused |
| A field of a type other than `text` or `checkbox` | Does not hold | "Unsupported": no verdict |
| A version 2 proof whose signer entry carries field members | Version is not read; judged by the hash alone | "Unsupported": no verdict |
| A version 3 proof in which no signer has field members | Version is not read | Fails |
| An entry with `fields` that is not an array, and no signed hash | Holds (read as no fields) | Fails |
| The hash the values are compared with | The one in the signed payload | The one in the proof entry, and the server's answer for that signer |
| The fields the signed payload names, and its required fields | Compared | Not compared |

`@bkey/doc-verify` gives the stricter answer in each row, and reports the
check page's "unsupported" as `unverifiable`.

## 8. Checking an email-link signer

`attestationJws` is a compact JWS with protected header
`{"alg":"RS256","kid":"<key id>","typ":"bkey-docsign-guest+jws"}`, signed with
a key from BKey's published set
(`https://api.bkey.id/v1/approvals/server-jwks.json`). Take the key set from
BKey directly: `verificationKeyUrl` is part of the file being checked.

After the signature verifies, its payload must have
`signingRequestBundleId` equal to the proof's, `signerId` equal to the entry's,
`documentHash` equal to the proof's, `method` equal to `email_link`, a string
`typedName` and `signedAt`, and a string `signerEmailSha256` which, when the
entry has a `signerEmail`, equals the SHA-256 of that address trimmed and
lower-cased. The rule is `checkGuestAttestation` in the server's `guest.ts`.

A pass here means BKey says so. It is not a signature of the signer's.

## 9. What no check of the file can show

- That the pages of the signed PDF are the document that was signed (see
  `documentHash` above). Compare the original file's SHA-256 with
  `documentHash`.
- Who a signer is, beyond the DID or the mailbox.
- That everyone asked to sign did: the proof lists those who signed.
- When a signature was made: `signedAt` and `created` are not signed.
- Whether a key was later replaced or revoked, for a DID named after its key.
