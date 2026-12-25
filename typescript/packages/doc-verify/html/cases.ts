// copyright © 2026 bkey inc. all rights reserved.

// The files the HTML checker's tests feed to the page and to the command.
// Nothing here is published.

import { fieldValuesHash } from '../src/fields.js';
import { main, type CliIo } from '../src/cli.js';
import { proofOf, sha256, signerEntry } from '../test/proofs.js';
import { blankPdf, pdfWithProof } from '../test/support.js';

export interface Case {
  name: string;
  signed: { name: string; bytes: Uint8Array };
  original?: { name: string; bytes: Uint8Array };
  expected?: string[];
  /** The first line the command prints for it. */
  firstLine: string;
}

export const HTML_IN_NAMES = '<img src=x onerror=window.__xss=1>';

export async function cases(): Promise<Case[]> {
  const original = await blankPdf();
  const documentHash = sha256(original);
  const anna = signerEntry({ documentHash });
  const signed = await pdfWithProof(proofOf(documentHash, [anna]), { original });
  const lease = { name: 'lease.pdf', bytes: original };

  // What anyone can do with a key of their own (src/verify.test.ts, "a proof
  // written by a stranger under a DID they just made").
  const changed = new TextEncoder().encode('%PDF-1.7 the lease, with another rent');
  const forgedHash = sha256(changed);
  const forged = await pdfWithProof(proofOf(forgedHash, [signerEntry({ documentHash: forgedHash })]), { original });
  const forgery = { signed: { name: 'forged-signed.pdf', bytes: forged }, original: { name: 'forged.pdf', bytes: changed } };

  // A file name, a box's label, an answer and a DID that are HTML: shown as the text they are.
  const input = {
    signerId: 'aaaaaaaa-0000-4000-8000-000000000003',
    salt: 'wTZ02ANz5wdUY1YZYvqa59OQMbyQmqEv8SGoHHGjcdw',
    fields: [{ id: 'f1', type: 'text', label: `<b>${HTML_IN_NAMES}</b>`, value: `<script>window.__xss=1</script>${HTML_IN_NAMES}` }],
  };
  const filled = signerEntry({ documentHash, signerId: input.signerId, salt: input.salt, fieldValuesHash: fieldValuesHash(input), fields: input.fields });
  const hostile = await pdfWithProof(
    proofOf(documentHash, [
      filled,
      signerEntry({ documentHash, signerId: 'aaaaaaaa-0000-4000-8000-000000000004', did: `did:bkey:${HTML_IN_NAMES.replaceAll(' ', ' ')}` }),
    ]),
    { original },
  );

  return [
    { name: 'valid', signed: { name: 'lease-signed.pdf', bytes: signed }, original: lease, firstLine: 'lease-signed.pdf: VALID for these keys' },
    {
      name: 'valid, the signer named',
      signed: { name: 'lease-signed.pdf', bytes: signed },
      original: lease,
      expected: [anna.signerDid],
      firstLine: 'lease-signed.pdf: VALID, signed by the DIDs you named',
    },
    { name: 'no original', signed: { name: 'lease-signed.pdf', bytes: signed }, firstLine: 'lease-signed.pdf: UNVERIFIABLE (original_not_supplied)' },
    {
      name: 'tampered: the signed text was changed',
      signed: {
        name: 'tampered-signed.pdf',
        bytes: await pdfWithProof(proofOf(documentHash, [{ ...anna, signedMessage: anna.signedMessage.replace('Lease', 'Loan') }]), { original }),
      },
      original: lease,
      firstLine: 'tampered-signed.pdf: INVALID (bad_signature)',
    },
    {
      name: 'tampered: another document given as the original',
      signed: { name: 'lease-signed.pdf', bytes: signed },
      original: { name: 'other.pdf', bytes: changed },
      firstLine: 'lease-signed.pdf: INVALID (document_hash_mismatch)',
    },
    { name: 'forgery with a fresh key', ...forgery, firstLine: 'forged-signed.pdf: VALID for these keys' },
    {
      name: 'forgery with a fresh key, the real signer named',
      ...forgery,
      expected: [anna.signerDid],
      firstLine: 'forged-signed.pdf: INVALID (expected_signer_missing)',
    },
    {
      name: 'names that are HTML',
      signed: { name: `${HTML_IN_NAMES}.pdf`, bytes: hostile },
      original: lease,
      firstLine: `${HTML_IN_NAMES}.pdf: UNVERIFIABLE (did_resolution_required)`,
    },
  ];
}

/** What `bkey-doc-verify` prints for a case, run over the same bytes held in memory. */
export async function commandOutput(c: Case): Promise<string[]> {
  const files = new Map([[c.signed.name, c.signed.bytes]]);
  if (c.original) files.set(c.original.name, c.original.bytes);
  const out: string[] = [];
  const io: CliIo = {
    readFile: async (path) => {
      const bytes = files.get(path);
      if (!bytes) throw new Error('ENOENT');
      return bytes;
    },
    out: (line) => out.push(line),
    err: (line) => out.push(line),
  };
  await main(
    [c.signed.name, ...(c.original ? ['--original', c.original.name] : []), ...(c.expected ?? []).flatMap((did) => ['--signer', did])],
    io,
  );
  return out;
}
