# @bkey/doc-verify

Check the signatures in a BKey-signed PDF from the file alone: no BKey account,
no request to BKey, and no trust in BKey's own check page.

Every PDF completed through BKey carries an attached file,
`bkey-sign-proof.json`. For each signer it holds their signature, the exact text
they signed, and their public key. This package reads that proof out of the PDF
and checks it.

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

## Signers this package cannot check

- **Signed from an email link.** Such a signer has no key. What stands in for
  their signature is BKey's own signed record that someone with access to that
  mailbox signed. Checking it needs BKey's published key, and proves BKey's
  word, not the signer's: `unverifiable` (`server_key_required`).
- **A replaced key.** After a signer replaces their key, their DID's document
  no longer lists the one they signed with: `unverifiable` (`key_not_listed`).
- **Proofs before version 2** hold no signature that can be checked from the
  file: `unverifiable` (`proof_version_unsupported`). So is any version this
  package does not know.

## Hostile files

The PDF is read by a small reader written for this one job. It follows the
file's cross-reference data to the attached proof and decodes that one stream.
It renders nothing and runs nothing. The file size (64 MiB), the proof size
(4 MiB), and every step of parsing are bounded; `maxPdfBytes` and
`maxProofBytes` change the first two. A damaged file is `invalid`
(`pdf_malformed`); an encrypted one, or one past a bound, is `unverifiable`.
Two attached files that could each be the proof are refused
(`proof_ambiguous`), because other readers would not agree on which to pick.

## Requirements

Node 20.19 or later, or a current browser. It needs `DecompressionStream` from
the platform and nothing else; the signature checks use
[`@noble/curves`](https://github.com/paulmillr/noble-curves).
