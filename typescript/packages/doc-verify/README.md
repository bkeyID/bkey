# @bkey/doc-verify

Check the signatures in a BKey-signed PDF from the file alone: no BKey account,
no request to BKey, and no trust in BKey's own check page.

Every PDF completed through BKey carries an attached file,
`bkey-sign-proof.json`. For each signer it holds their signature, the exact text
they signed, and their public key. This package reads that proof out of the PDF
and checks it.

What that shows is that the keys in the file signed this document. It does not
show that BKey issued the file, or that a key is held by the person you
expect: see [What `valid` does not mean](#what-valid-does-not-mean) before
relying on it.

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

`--signer <did>` names a DID you expect to have signed, one you got from the
signer and not from this file; give it once for each signer. With it, the
answer is `valid` only if every DID named signed and nobody else did.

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

1. **A key signed.** An Ed25519 or secp256k1 signature verifies over the
   signed text with the public key in the proof.
2. **It signed this request.** The signed text is a document signing request
   addressed to the signer's DID, and it names the request's details by hash.
3. **The request is for this document.** Those details name this envelope and
   the SHA-256 of the document.
4. **The key is the one the DID is named after** (`did:bkey:<key>`,
   `did:key:<key>`). That ties the key to the DID's spelling and to nothing
   else: anyone can make a key and name a DID after it. If the DID is named
   after another key, the answer is `unverifiable` unless you pass a
   `resolveDid` and the DID's document lists the key today.
5. **The answers are the ones signed.** If boxes were filled in, the answers
   shown hash, with their salt, to the hash inside the signed request.
6. **If you named the signers** (`expectedSigners`, `--signer`): every DID you
   named has a signature that checks, and no signer has a DID you did not
   name.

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
- **Not that BKey issued the file, and not that the signer is who you
  expect.** Anyone can take a PDF, change it, make a new key, name a DID after
  it (`did:bkey:<their key>`) and write a whole proof under that DID. Checked
  with the changed PDF as the original, that file is `valid`: every check
  above passes, because a key did sign it. Nothing here tells that file from
  one BKey issued. The text output never prints a bare `VALID`: it reads
  `VALID for these keys`, `VALID by BKey's records` when no signer holds a
  key, or both, with a line under it saying what that rests on; and
  `result.notChecked` has `issued_by_bkey`. To close it, do one of:
  - Get each signer's DID from the signer, by some way other than this file,
    and pass it: `--signer <did>` (once for each), or `expectedSigners` in
    code. A file signed by any other DID is then not `valid`
    (`signer_not_expected`, `expected_signer_missing`).
  - Check the file at bkey.id, for as long as BKey is there to ask. That is
    BKey's word, which is what this package is for not needing.

  This package does not read the seal BKey puts on the PDF, which is what
  could show the file is BKey's without asking BKey.
- **Not who the signer is.** A signature shows that the holder of a key signed.
  Nothing in the proof ties the key to a legal name. With `--signer`, who
  holds the DID rests on where you got the DID.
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

## Naming the signers you expect

```ts
const result = await verifyPdf(pdf, {
  original,
  expectedSigners: ['did:bkey:z6Mk…'], // from the signer, not from the file
});
```

- Every DID named must have a signature that checks. One with none makes the
  result `invalid` (`expected_signer_missing`). An entry that merely names
  the DID changes nothing: the DID in an entry is not signed until its
  signature checks. The result is `unverifiable` instead only when a key did
  sign under that DID and the file cannot say whether the key is the DID's
  (a replaced key, with no `resolveDid`), or the signer's group did not count
  them.
- Every result says which DIDs were expected (`result.expectedSigners`), also
  one that failed before any signer was read.
- A signer whose DID is not named is `unverifiable` (`signer_not_expected`),
  and so is the result. A signer with no DID (an email link, or a link from
  the sender) can never be named, so a file with one is not `valid` under
  `expectedSigners`.
- DIDs are compared letter for letter. An empty list expects nobody.
- Signer groups are counted exactly as without it. A member of a group counts
  as having signed only if the group counted their signature; a member who
  did not sign, or whose seat could not be confirmed, is missing if you named
  them. A member who signed and was not named is `signer_not_expected`, so
  name the members who signed, not the whole group.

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

The list in the proof is not signed. What is signed is the rule each member
who signed signed under: the group, its name, its threshold, its size, and a
hash of who its members are. So nothing the list says of a group is taken on
its word:

- **The members are hashed again.** A group names its members (`members`: a
  DID each, or the hash of the email address the sender invited) and the hash
  of that list (`membersHash`). The hash is made again here and must be the
  one stated (`group_members_hash_mismatch`). A list not written the one way
  the hash allows (lowercase UUIDs, a DID or 64 hex digits, in order, each
  once, no stray space or line break) is refused before it is hashed
  (`group_members_malformed`). A group that does not state both is refused
  (`group_members_missing`): there is no older form to read.
- **Every member exactly once.** Those listed as signed and as not signed
  must together be exactly the group's members, `size` of them
  (`group_size_mismatch`, `group_members_mismatch`).
- **The rule is the one the members signed.** A member who signed with their
  own key signed a request that names the group, its name, its threshold, its
  size and the members hash. A member who signed from an email link has the
  same five in BKey's signed record of the signing, read only once that
  record's signature has verified. If the proof states another, or a rule
  names a group and the proof does not count that signer in it (or has no
  `groups` at all), that signer is `invalid` (`quorum_mismatch`). A signed
  rule that matches but carries something more than those five members is
  `unverifiable` (`groups_unsupported`) and does not count either.
- **A member counts only in their own seat.** For a seat the members name by
  DID, that DID signed. For a seat named by address, BKey's record of an
  email-link signing names that address. Anyone else in the seat is `invalid`
  (`group_seat_mismatch`). So an outsider cannot be seated: rewrite the
  members and the real members' signatures name another list; keep them and
  the seat names someone else.
- **One member out of place refuses the group**, whether or not the threshold
  is reached without them.
- **Who signed is counted again.** A member counts only when their own entry
  in `signers` is `valid`. `group.met` and `group.signed` are that count; the
  proof's own "met" cannot make a group pass. Fewer than the threshold is
  `invalid` (`group_threshold_not_met`); a threshold reached only with
  signatures that could not be checked is `unverifiable`
  (`group_threshold_unconfirmed`).
- **Each signer counts once.** Two members of a group who share a DID, a key
  (by its bytes), or, for email-link members, the address in BKey's signed
  record, are one signer listed twice: the group is `invalid`
  (`group_member_duplicate`) and the second is in `group.notCounted`.
- **A member who did not sign is never a signer.** `group.notSigned` lists
  them with the proof's reason (`not_needed`, `declined`, `did_not_sign`). A
  proof in which one of them also appears among the signers is refused
  (`group_non_signer_signed`), as is one that lists a member twice
  (`group_member_duplicate`) or counts a signature it does not hold
  (`group_member_unknown`).
- **Anything it does not know is not passed.** A group that carries a member
  this package does not know, a reason for not signing, a kind of member or a
  kind of hash it does not know, is `unverifiable` (`groups_unsupported`).

More signatures than the threshold are fine and are counted: "2 of 3 required;
3 signed". Any signature present that fails still makes the whole result
`invalid`, even if the threshold is met without it. A member the sender
vouched for is not counted toward a group: BKey's record of such a signing
names no group.

These are the BKey server's own rules for a group, and its own test vectors
(two proofs it accepts, thirteen it refuses, with real signatures) are run
through this package as they stand.

**What the file still cannot show.**

- **A member invited by email address who signed in the app.** Their seat is
  named by the address; they signed with a DID; nothing in the file ties the
  two. BKey's own check counts them on its records. This package does not
  count them: they are in `group.seatUnconfirmed`, and a group that needs
  them to reach its threshold is `unverifiable` (`group_seat_unconfirmed`),
  not `valid` and not `invalid`. An honest proof and a stranger's key in that
  seat look the same from the file. Ask BKey's check page for such a
  document.
- **That the members are the people the sender chose.** Every counted member
  signed the same list, so nobody can be added to a group whose members
  signed. But if every counted signature was made by one forger, with one
  list they all name, nothing in the file tells. Compare each counted
  signer's DID (it is in the group's line, in `result.signers` and in
  `group.members`) with the people you expect, as you would for any signer.
- **That two members are two people.** Different DIDs, keys or addresses
  count as two.
- **What became of those who did not sign.** Who they are is in the signed
  members; their names and why they did not sign are the proof's word.

`result.notChecked` says each of these when it applies (`group_seat_address`,
`group_member_identity`, `group_members`). A document with no group has no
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

## The checker as one HTML file

`bkey-doc-verify.html` is this package as a single page you can save and open
from disk, with the network off. Choose the signed PDF (or drop it on the
page), and optionally the original and the DIDs you expect to have signed. It
shows the same text the command prints, made by the same code.

```bash
cd typescript
pnpm install
pnpm --filter @bkey/doc-verify build:html
# writes packages/doc-verify/dist/bkey-doc-verify.html and prints its SHA-256
```

For now the file is built from source: it is not attached to a release or
hosted anywhere. A copy you were sent is only as good as where you got it;
building it yourself from a commit you chose is the way to know what it is.
The build gives the same bytes each time for the same sources and
dependencies.

- **Nothing leaves the page.** The files are read in the page with the
  browser's File API. The page holds one script and one style sheet, both
  inline, and loads nothing: no script, font, image or style from anywhere.
  Its Content-Security-Policy is `default-src 'none'` with `connect-src
  'none'`, and allows that one script and that one style sheet by their
  SHA-256, not by `'unsafe-inline'`, so nothing else can run and nothing can
  be sent.
- **It never uses the network.** There is no `--online` in the page. A signer
  with a replaced key, or one who signed from an email link or from a link
  the sender gave them, is `unverifiable` with its reason, as in
  [Signers that need more than the file](#signers-that-need-more-than-the-file).
  Use the command with `--online` for those.
- **The same limits.** A file over 64 MiB is not read.
- **Text only.** Names, answers and DIDs from the file are written to the
  page as text, never as HTML, with the same characters replaced by `?` as in
  the command's output.
- **The same answer, and the same things it does not prove.** Everything in
  [What `valid` does not mean](#what-valid-does-not-mean) holds for the page
  exactly as for the command: not that the signed PDF's pages are the
  original, not that BKey issued the file, not who the signer is, not that
  the key is still theirs, not that everyone signed, not when, not the PDF's
  own certificate signature, not the stamps. The result lists what was not
  checked every time. Where its text says `--signer`, the page's box for the
  DIDs you expect is meant.

The page also does not show that the copy of the page you opened is the one
built from this source. Nothing in a file can show that of itself.

It has been run in Chrome (see `html/browser.test.ts`, which opens the built
file from disk with the network off). Firefox and Safari have not been tried.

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

Node 20.19 or later, or a current browser (tried in Chrome, as the HTML
checker; not in Firefox or Safari). It needs `DecompressionStream` from
the platform and nothing else; the signature checks use
[`@noble/curves`](https://github.com/paulmillr/noble-curves).
