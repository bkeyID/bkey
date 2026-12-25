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

A PDF can be written so that two readers see two different files. A checker
must not pick one reading; it must refuse the file. Refuse:

- more than one attachment that could be the proof, by tree key or by file
  name (the same attachment listed twice is one attachment);
- a dictionary with the same key twice;
- a cross-reference section that lists one object number twice;
- a `stream` keyword not followed by CR LF or LF (a lone CR is not a line
  end), or stream data that does not end, after at most one line end, at
  `endstream`;
- `true`, `false` or `null` not followed by white space or a delimiter;
- a damaged cross-reference table (never rebuild one by scanning the file).

Report as unsupported, not as damaged: a file with both a cross-reference
table and a cross-reference stream for one revision (`/XRefStm`), which
readers combine differently; an encrypted file; a filter or predictor the
checker does not undo.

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

### A signer the sender vouched for

Written from `bkey-id-backend` pull request 1158 at commit `c432b425` (with
1155 and 1156 under it), not yet on that repository's default branch when
this was written.

```json
{
  "assurance": "embedded_sender_vouched",
  "signerId": "<row id>",
  "signerDid": null,
  "signerEmail": "<the address the sender named; may be absent>",
  "typedName": "<the name they typed>",
  "identifiedBy": "<the sender's name>",
  "identityStatement": "Identified by <the sender's name>, not by BKey",
  "signatureType": "BKeyGuestEmbedded2026",
  "attestationJws": "<compact JWS>",
  "verificationKeyUrl": "https://api.bkey.id/v1/approvals/server-jwks.json",
  "signedAt": "<ISO time>"
}
```

This signer opened a link that the sender's own product showed them, typed
their name and agreed. They have no key, and nobody showed control of the
address: it is only what the sender named. The sender vouches for who signed.
BKey did not check. Section 8.1 says how to check the record and how to
report the signer.

## 3. Checking a signer who has a key

All of these must hold. The server's rule is `checkProofSigner` in
`src/modules/doc-signing/verify.ts`.

1. `signerDid`, `verificationMethod`, `signatureValue` and `signedMessage` are
   strings, and `publicKeyMultibase` is a string.
2. `signedMessage` is, line for line, the text below (section 3.1), its DID
   line is exactly `signerDid`, and its `Transaction` line is exactly
   `Transaction: doc_signing`. `verificationMethod` starts with `signerDid`
   followed by `#`.
3. Its `Payload Hash` line names the lower-case hex SHA-256 of the canonical
   JSON (section 6) of `payload`.
4. `payload.signingRequestBundleId` equals the proof's
   `signingRequestBundleId`, and `payload.documentHash` equals the proof's
   `documentHash`.
5. `signatureValue` is written exactly as the server writes it (standard
   base64, padded: section 5) and, decoded, verifies over the UTF-8 bytes of
   `signedMessage` with the key.
6. The field values hold (section 7).
7. No other signer entry in the proof has the same signed text or the same
   signature (for an email-link signer, the same `attestationJws`). Nothing
   in a request without fields names the `signerId`, so an entry copied under
   another `signerId` would count one signature as two signers. Compare the
   bytes that are verified, not the strings in the proof: the UTF-8 bytes of
   `signedMessage` and the decoded bytes of `signatureValue`. More than one
   string can give the same bytes.

### 3.1 The signed text

The server builds it like this (`src/modules/signing/message.ts`). Split on
`\n`, it is exactly eleven lines:

```text
 0  <requester name> requests your signature:
 1  <signer DID>
 2
 3  <display text>
 4
 5  Transaction: doc_signing
 6  Requester: <requester name>
 7  Challenge: <64 lower-case hex>
 8  Payload Hash: <64 lower-case hex>
 9  Issued At: <ISO time, UTC, ending in Z>
10  Expiration Time: <ISO time, UTC, ending in Z>
```

(The numbers are not part of the text.) The server replaces every `\n` in the
requester's name and the display text with a space, so neither can hold a line
of its own. With no requester name, line 0 says `Unknown` and line 6 is
`Requester:` followed by one space; otherwise the two names are the same. The
server would write a time it does not have as nothing; a signing request
always has both, so refuse a text with either time empty.

Refuse a `signedMessage` that holds half a surrogate pair. It is not text, and
encoded to UTF-8 it becomes U+FFFD: a string with one and a string with a real
U+FFFD are the same signed bytes.

**Check the text by position, not by looking for lines.** The server's own
`checkProofSigner` accepts any text whose second line is the DID and which has
a line `Transaction: doc_signing` and a line `Payload Hash: <h>` anywhere. A
text signed for another purpose (a login, say) whose free text spells out
those two lines would pass that rule. A checker must require all eleven lines,
each in its place with its label, and nothing else: no line more, less, twice
or moved. `@bkey/doc-verify` does; a text of any other shape is
`request_mismatch`.

What the server does not strip from the free text is `\r` and the other
characters a screen may show as a line break. They cannot move a line for a
checker that splits on `\n`, but a phone could show the signer a text that
looks like it has lines it does not have.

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

`ec 01` is an X25519 key and never signs.

The server writes `signatureValue` with Node's `toString('base64')`: the
standard alphabet (`+` and `/`), padded with `=`, no white space, and zero in
the bits the last character does not use. Require exactly that spelling:
decode, encode again, and compare with the string. The server's own reader
(`Buffer.from(text, 'base64')`) is looser: it also takes the URL-safe
alphabet, skips padding and any character outside the alphabet, and stops at
the first `=`. Under that rule one signature has many spellings, and a copy
of an entry spelled another way would not look like a copy.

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
| Where a field is (`page`, `x`, `y` in the entry) | Not compared with the payload's `pageNumber`, `x`, `y` | Not compared |

`@bkey/doc-verify` gives the stricter answer in each row, and reports the
check page's "unsupported" as `unverifiable`. The positions in the entry are
not signed: it orders a signer's answers by the positions in the signed
payload and does not use the entry's.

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

A key set can hold more than one key under one `kid`; try each. If no key
under the record's `kid` can be used at all (not RSA, under 2048 bits, or the
runtime cannot load it), nothing was checked: that is "could not be checked",
not "forged".

A pass here means BKey says so. It is not a signature of the signer's.

### 8.1 Checking a signer the sender vouched for

The same check, on a record of another kind. The protected header is
`{"alg":"RS256","kid":"<key id>","typ":"bkey-docsign-embedded+jws"}`. After
the signature verifies, the payload must have `method` equal to
`embedded_sender_vouched`, a non-empty string `vouchedBy` (the sender, by the
name the signer was shown), and everything section 8 requires of the
envelope, the signer entry, the document hash, `typedName`, `signedAt` and
`signerEmailSha256`.

**The two kinds never pass for each other.** Which kind to check is decided
by the entry's `assurance`, and the record must be of that kind twice over:
by `typ` and by `method`. An entry that says `email_link` over a record whose
`typ` is `bkey-docsign-embedded+jws` fails, and so does the reverse; a record
with one kind's `typ` and the other's `method` fails. Otherwise a signer
nobody identified could be shown as one who controlled a mailbox.

The entry repeats the sender as `identifiedBy` and `identityStatement`. Both
are unsigned. Take the sender from `vouchedBy` in the record, and refuse an
entry whose `identifiedBy` is not `vouchedBy`, or whose `identityStatement` is
not `Identified by <vouchedBy>, not by BKey`. (The server's own check does
not compare them; `@bkey/doc-verify` does.)

**How to report one.** In the words `Identified by <sender>, not by BKey`,
wherever the signer is shown, whether or not the record checked. Never as an
email-link signer, never as verified by BKey, and never without those words
beside a signer who showed a key or a mailbox. A pass means: BKey's record
says someone opened that link, typed that name and agreed, and the sender
vouches for who it was.

**An `assurance` a checker does not know is not a pass.** It must not be
checked as one of the kinds it does know: a checker written before this kind
existed reports such a signer as one it cannot check.

## 9. What no check of the file can show

- That the pages of the signed PDF are the document that was signed (see
  `documentHash` above). Compare the original file's SHA-256 with
  `documentHash`.
- Who a signer is, beyond the DID or the mailbox. For a signer the sender
  vouched for there is neither: only the sender's word.
- That everyone asked to sign did: the proof lists those who signed.
- When a signature was made: `signedAt` and `created` are not signed.
- Whether a key was later replaced or revoked, for a DID named after its key.

## 10. Signer groups ("any M of these N")

Written from `bkey-id-backend` pull request 1154 at commit `2ed077bf`
(`docs/specs/doc-signing-quorum-v1.md`, with 1149, 1151, 1157 and 1153 under
it), not yet on that repository's default branch when this was written.

An envelope can name a group of its signers and a threshold. The document
completes when every signer in no group has signed and every group has
reached its threshold. The proof of such a document has one more top-level
member; the version stays 2 (or 3 with field values):

```json
"groups": [
  {
    "groupId": "<the group's id>",
    "name": "Board",
    "threshold": 2,
    "size": 3,
    "met": true,
    "signed": ["<signerId>", "<signerId>"],
    "notSigned": [{ "signerId": "<row id>", "name": "Cy", "outcome": "not_needed" }]
  }
]
```

`signed` names entries of `signers` by `signerId`. `outcome` is `not_needed`
(the group closed before they answered), `declined` or `did_not_sign`. Nobody
in `notSigned` has an entry in `signers` or `signatures`. A document with no
group has no `groups` member.

The request of a member who signs with their own key carries, in `payload`:

```json
"quorum": { "groupId": "<the group's id>", "groupName": "Board", "threshold": 2, "size": 3 }
```

The signed text names the payload by hash (section 3), so each such signature
is over the rule it was given under. `groups` itself is signed by nobody.

A checker must:

1. Refuse `groups` that is not a non-empty list of objects each holding a
   non-empty string `groupId`, a string `name`, integers `threshold` and
   `size` with 1 ≤ `threshold` ≤ `size`, a boolean `met`, a list of strings
   `signed`, and a list `notSigned` of `{ signerId, name, outcome }` (`name` a
   string or `null`).
2. Refuse a proof in which two groups share a `groupId`; one `signerId` is in
   two groups, twice in one, or in both `signed` and `notSigned`; `signed`
   names an id that is not in `signers`; `notSigned` names an id that is in
   `signers`; or a group lists more members (`signed` plus `notSigned`) than
   its `size`.
3. Not pass a group object, or a `notSigned` entry, with a member it does not
   know, or an `outcome` it does not know: such a member may change what the
   group means. Report it as unknown, never as a pass.
4. For each signer with a key (section 3), compare `payload.quorum` with the
   group whose `signed` lists that signer: `groupId`, `groupName` (with the
   group's `name`), `threshold` and `size` must be equal. A signer whose
   payload has `quorum` and whom no group lists, a listed signer whose payload
   has none, and any `quorum` in a proof with no `groups`, all fail. The last
   is what stops `groups` being cut out to pass a threshold document off as
   one that listed everyone. A `payload.quorum` that matches but has a
   member other than those four is not a pass either: what the signer signed
   may be a rule the checker does not know. Report that signer as unknown and
   do not count them.
5. Count, for each group, the `signed` ids whose entry in `signers` passes
   every check, this one included. The group is met only when that count is at
   least `threshold`. Do not read `met` for this. A proof whose `met` is
   `false` is refused whatever the count: the server never completes a
   document with a group that fell short.
6. Count each signer once. Among the entries counted for one group, no two
   may be the same signer under two `signerId`s: the same `signerDid`; the
   same key (compare the decoded key bytes, not the multibase string); or,
   for entries with no key (sections 8 and 8.1), the same `signerEmailSha256`
   in BKey's record, compared without regard to letter case. A group with
   such a pair fails, and the second entry is not counted. Section 3's rule 7
   only stops a copied entry; it does not stop one key signing two different
   requests under two ids and meeting "2 of 3" alone.
7. Report `notSigned` as people who did not sign, with the outcome, never
   among the signers.

More signatures than the threshold are valid and are counted: a phone can
commit a signature just before the group closes. A signature that is present
and fails makes the proof fail as before, even when the threshold is met
without it.

The server's rules 2 to 5 are in the quorum specification's "What the
standalone verifier must learn". Comparing `groupName`, refusing `met: false`,
refusing more members than `size`, and rules 3 and 6 go beyond it;
`@bkey/doc-verify` does all of them.

What the file cannot show:

- Who the members in `notSigned` were, and why they did not sign. No
  signature covers them.
- That a member who signed from an email link (section 8) signed under the
  group's rule. BKey's record of such a signing does not name the group, its
  threshold or its size. A group whose counted members all signed that way
  has a threshold and size that are the proof's word alone.
- **That a signer counted toward a group was a member of it, and that the
  signers counted are different people.** The proof names a member only by
  `signerId`, and a signed request names the envelope, the document and the
  group's rule but neither the `signerId` nor a list of members. Anyone
  holding the PDF can make a key, sign such a request and list it under a
  seat nobody signed for; a DID named after its key binds offline. A 2-of-3
  group with one real signature then reads as met. Rule 6 makes one key, DID
  or address count once; it does not stop two keys. A checker must say that
  membership is not checked whenever it reports a group, and show each
  counted signer's DID.
- Which signers in no group were required. That is unchanged (section 9).
  The same signer may appear there under two ids (the server refuses the same
  DID or address twice when the envelope is made, not a DID and an address of
  one account): a checker reports each entry with its DID and counts nothing.

Still to come from the server, to be enforced here when it lands: a record
for a member with no key that binds the group's rule; `signed` plus
`notSigned` equal to `size`, every member exactly once; and signed test
vectors.

Test values:
[`doc-signing-quorum-proof-groups.json`](../typescript/packages/doc-verify/test/fixtures/doc-signing-quorum-proof-groups.json),
the people, the `groups` member and the summary lines of the server's own
tests.
