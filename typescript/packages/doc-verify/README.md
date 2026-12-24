# @bkey/doc-verify

Check the signatures in a BKey-signed PDF from the file alone: no BKey account,
no request to BKey, and no trust in BKey's own check page.

Every PDF completed through BKey carries an attached file,
`bkey-sign-proof.json`. For each signer it holds their signature, the exact text
they signed, and their public key. This package reads that proof out of the PDF
and checks it.

## Run it

```bash
npx @bkey/doc-verify lease-signed.pdf --original lease.pdf
```

`lease.pdf` is the document as it was before signing: the file that was sent
out for signature. The command prints the answer for the file and for each
signer, then what it checked and what it did not. It needs no account and
makes no request.

| Exit code | Meaning |
| --- | --- |
| 0 | `valid` |
| 1 | `invalid` |
| 2 | `unverifiable` |
| 64 | Bad usage, or a file that cannot be read |

`--json` prints one JSON object instead. `--online` looks up what the file
alone cannot settle (see [Using the network](#using-the-network-when-you-choose-to));
`--api-url <url>` names the BKey API to ask.

## Use it from code

```ts
import { readFile } from 'node:fs/promises';
import { verifyPdf } from '@bkey/doc-verify';

const result = await verifyPdf(await readFile('lease-signed.pdf'), {
  original: await readFile('lease.pdf'), // the file that was sent out for signature
});

console.log(result.status); // 'valid' | 'invalid' | 'unverifiable'
for (const signer of result.signers) {
  console.log(signer.signerDid, signer.status, signer.reason ?? '');
}
for (const note of result.notChecked) console.log('not checked:', note.text);
```

`verifyPdf` makes no request and opens no file. It works on the bytes you give
it and never throws for anything in them.

## The three answers

| Status | Meaning |
| --- | --- |
| `valid` | Every check below was made, and passed. |
| `invalid` | A check was made and failed. `reason` says which. |
| `unverifiable` | A check could not be made. It is never a pass, and it is not a finding against the document either. `reason` says what was missing. |

The result has one status overall, one for the document, and one for each
signer. The overall status is `invalid` if anything is, otherwise
`unverifiable` if anything is, otherwise `valid`.

## What `valid` means

For every signer in the proof:

1. **They signed.** Their Ed25519 or secp256k1 signature verifies over the
   signed text with the public key in the proof.
2. **They signed this request.** The signed text is a document signing request
   addressed to their DID, and it names the request's details by hash.
3. **The request is for this document.** Those details name this envelope and
   the SHA-256 of the document.
4. **The key is theirs.** The key is the one their DID is named after
   (`did:bkey:<key>`, `did:key:<key>`), which needs nobody's word. If the DID
   is named after another key, the answer is `unverifiable` unless you pass a
   `resolveDid` and the DID's document lists the key today.
5. **The answers are theirs.** If they filled in boxes, the answers shown hash,
   with their salt, to the hash inside the request they signed.

And for the document: the **original you supplied** has the SHA-256 that the
proof and every signer's request name.

## What `valid` does not mean

- **Not that the signed PDF's pages are the original.** The signers signed the
  hash of the document as it was *before* signing. BKey then draws the stamps
  and attaches the proof, which makes a new file with a new hash, and the
  original is not inside it. So the signed PDF on its own cannot show that its
  pages are what was signed: anyone can attach a real proof to another PDF.
  Without `original` the result is `unverifiable` (`original_not_supplied`),
  even when every signature is good. With it, what is tied to the signatures is
  the original. Read that file.
- **Not who the signer is.** A signature shows that the holder of a key signed.
  Nothing in the proof ties the key to a legal name.
- **Not that the key is still theirs.** A DID named after its key says nothing
  about whether that key was later replaced or revoked.
- **Not that everyone signed.** The proof lists the people who signed, not the
  people who were asked to.
- **Not when.** The times in the proof are the server's word. The signed text
  carries only when the request was issued and when it expires.
- **Not the PDF's own certificate signature** (a PAdES seal), if it has one.
  This package does not read it.
- **Not the stamps** drawn on the pages.

`result.notChecked` lists these, as they apply to the file at hand, every time.

## Signer groups: any M of these N

A document can name a group of its signers and a number: "any 2 of these 3
must sign". Its proof then has a `groups` list, and the result has
`result.groups`, one entry per group:

```ts
for (const group of result.groups ?? []) {
  console.log(group.name, group.summary, group.status);
  // Board  2 of 3 required; 2 signed (did:bkey:z6Mk… and did:bkey:z6Mk…)  valid
}
```

The list in the proof is not signed, so nothing it says of a group is taken on
its word:

- **Who signed is counted again.** A member counts only when their own entry in
  `signers` is `valid`. `group.met` and `group.signed` are that count; the
  proof's own "met" cannot make a group pass. Fewer than the threshold is
  `invalid` (`group_threshold_not_met`); a threshold reached only with
  signatures that could not be checked is `unverifiable`
  (`group_threshold_unconfirmed`).
- **Each signer counts once.** What is counted is distinct members, not
  entries. Two members of a group who share a DID, a key (by its bytes), or,
  for members with no key, the address in BKey's signed record, are one
  signer listed twice: the group is `invalid` (`group_member_duplicate`) and
  the second is in `group.notCounted`. Otherwise one key could sign for two
  seats and meet "2 of 3" alone.
- **The rule is the one the members signed.** A member who signed with their
  own key signed a request that names the group, its name, its threshold and
  its size. If the proof states another, or a request names a group and the
  proof does not count that signer in it (or has no `groups` at all), that
  signer is `invalid` (`quorum_mismatch`) and does not count. A signed rule
  that matches but carries something more than those four members is
  `unverifiable` (`groups_unsupported`) and does not count either.
- **A member who did not sign is never a signer.** `group.notSigned` lists
  them with the proof's reason (`not_needed`, `declined`, `did_not_sign`). A
  proof in which one of them also appears among the signers is refused
  (`group_non_signer_signed`), as is one that lists a member twice
  (`group_member_duplicate`), counts a signature it does not hold
  (`group_member_unknown`), or lists more members than the group's size
  (`group_size_mismatch`).
- **Anything it does not know is not passed.** A group that carries a member
  this package does not know, or a reason for not signing it does not know, is
  `unverifiable` (`groups_unsupported`).

More signatures than the threshold are fine and are counted: "2 of 3 required;
3 signed". Any signature present that fails still makes the whole result
`invalid`, even if the threshold is met without it.

What stays the proof's word: who the members were who did not sign, and why.

**Membership is not checked, and cannot be.** Nothing in the file shows that a
signer counted toward a group was a member of it, or that the signers counted
are different people. The proof names a member only by a row id. Anyone
holding the PDF can make a key, sign a request that names this envelope,
document and group, and list it under a seat nobody signed for: that reads as
`valid`, "2 of 3 required; 2 signed". The check that no two counted signers
share a DID, key or address stops one key holding two seats; it does not stop
two keys. Compare each counted signer's DID (it is in the group's line and in
`result.signers`) with the people you expect, as you would for any signer.
`result.notChecked` says this (`group_member_identity`) whenever a proof has
groups. And a member with no key (an email
link, or a link from the sender) signed nothing that names the group: BKey's
record of that signing does not carry the rule. Both are in
`result.notChecked` when they apply. A document with no group has no
`result.groups` and is checked exactly as before.

## Signers that need more than the file

- **A replaced key.** A signer whose DID is not named after the key they signed
  with is `unverifiable` (`did_resolution_required`) until you pass a
  `resolveDid`. If their DID's document no longer lists that key, because they
  have replaced it or closed their account, they stay `unverifiable`
  (`key_not_listed`): nothing outside BKey can tell that apart from a key that
  was never theirs.
- **Signed from an email link.** Such a signer has no key. What stands in for
  their signature is BKey's own signed record that someone with access to that
  mailbox typed a name and agreed. Without BKey's published keys they are
  `unverifiable` (`server_key_required`; `server_key_unusable` when the keys
  given hold none that could be checked with; `server_key_fetch_failed` when
  the command's `--online` could not get them). With `serverKeys` the record is
  checked and they can be `valid`, and that `valid` rests on BKey's word, not
  on anything of the signer's. `signer.assurance` is `email_link` for them.
- **Identified by the sender, not by BKey.** A signer who signed from a link
  the sender's own product showed them (`signer.assurance` is
  `embedded_sender_vouched`). They have no key and showed control of no
  mailbox: the sender vouches for who they were, and BKey did not check. Like
  an email-link signer they need `serverKeys`, and BKey's record of the
  signing is then checked as a record of that kind and no other. `valid` for
  them means that record checks. It does not mean anyone identified them.
  Every form of the result says so: `signer.identityStatement` is
  `Identified by <sender>, not by BKey` (the sender's name is
  `signer.identifiedBy`, taken from BKey's signed record, never from the
  unsigned entry), the text output puts it beside the signer's name and under
  the overall answer, and `result.notChecked` has `sender_vouched_signer`.
  Show `identityStatement` wherever you show such a signer; do not list them
  with signers who showed a key or a mailbox as if they were the same.
- **A way of signing this package does not know** is `unverifiable`
  (`assurance_unknown`). It is never checked as one of the kinds it does know.
- **Proofs before version 2** hold no signature that can be checked from the
  file: `unverifiable` (`proof_version_unsupported`). So is any version this
  package does not know.

## Using the network, when you choose to

Nothing above makes a request. `@bkey/doc-verify/network` is the only code in
the package that can, and it runs only if you import it and pass it in:

```ts
import { verifyPdf } from '@bkey/doc-verify';
import { fetchBkeyServerKeys, httpsDidResolver } from '@bkey/doc-verify/network';

const result = await verifyPdf(pdf, {
  original,
  resolveDid: httpsDidResolver(), // did:bkey from api.bkey.id, did:web from its own host
  serverKeys: await fetchBkeyServerKeys(), // only needed for signers with no key of their own
});
```

Know what that changes:

- `resolveDid` is called only for a signer whose DID is not named after their
  key. It tells the host you ask which DID you are checking, and for a
  `did:bkey` DID that host is BKey: for that signer you are taking BKey's word
  that the key is theirs.
- `serverKeys` are read from the BKey API URL you name, never from the URL
  written in the proof, which is part of the file being checked.
- Both use HTTPS only, send no credentials, follow no redirects, and stop at
  10 seconds and 256 KiB.

You can also write `resolveDid` yourself, for instance over a cache of DID
documents you already trust.

## Hostile files

The PDF is read by a small reader written for this one job. It follows the
file's cross-reference data to the attached proof and decodes that one stream.
It renders nothing and runs nothing. The file size (64 MiB), the proof size
(4 MiB), and every step of parsing are bounded; `maxPdfBytes` and
`maxProofBytes` change the first two. A damaged file is `invalid`
(`pdf_malformed`); an encrypted one, or one past a bound, is `unverifiable`.
Two attached files that could each be the proof are refused
(`proof_ambiguous`), because other readers would not agree on which to pick.

The reader is stricter than the PDF readers people use, on purpose: where a
file could be read two ways it is refused, never guessed at. A dictionary with
one key twice, an object listed twice in one cross-reference section, a
`stream` keyword without its line end, or a stream that does not end where its
length says, is `pdf_malformed`. A file with both a cross-reference table and
a cross-reference stream for one revision is `pdf_unsupported`.

The text a signer signed is checked the same way: line for line against the
text the server writes, eleven lines in order. A text with those lines
somewhere inside it, signed for another purpose, is `request_mismatch`. Two
signer entries holding the same signature are `signer_duplicate`. A signature
must be spelled exactly as the server writes it (standard base64, padded): one
spelled another way is `bad_signature`, so the same signature cannot be shown
twice looking different.

If this package itself fails, the answer is `unverifiable` (`internal_error`):
its own failure is never a finding about the document.

The command-line tool replaces every control and formatting character in what
it prints (names, answers, DIDs, the file name) with `?`, and writes them as
`\uXXXX` in `--json`.

## Checking it yourself

You do not have to trust this package either. [`specs/doc-sign-proof.md`](../../../specs/doc-sign-proof.md)
describes the proof, the text a signer signs, the hashes and every check on
this page, in enough detail to build the checker again in another language.
The field-value hash has shared test vectors in
[`test/fixtures`](./test/fixtures); they are a byte-for-byte copy of the BKey
server's, and `test/fixtures/SOURCE.json` records the commit they came from.

A quick check by hand, with nothing but standard tools: open the PDF's
attachments in any PDF reader, save `bkey-sign-proof.json`, and compare
`documentHash` in it with `shasum -a 256 lease.pdf`.

## Requirements

Node 20.19 or later, or a current browser. It needs `DecompressionStream` from
the platform and nothing else; the signature checks use
[`@noble/curves`](https://github.com/paulmillr/noble-curves).
