// copyright © 2026 bkey inc. all rights reserved.

import { describe, expect, it } from 'vitest';
import { ed25519Key } from '../test/keys.js';
import { ENVELOPE_ID, proofOf, sha256, signerEntry } from '../test/proofs.js';
import { blankPdf, pdfWithProof } from '../test/support.js';
import { main, USAGE, type CliIo } from './cli.js';
import { exitCodeFor, formatResult } from './format.js';
import { verifyPdf } from './verify.js';

const original = await blankPdf();
const documentHash = sha256(original);
const entry = signerEntry({ documentHash });
const signed = await pdfWithProof(proofOf(documentHash, [entry]), { original });

/** Run the command over files held in memory; nothing touches the disk or the network. */
async function run(argv: string[], files: Record<string, Uint8Array | 'too_large'> = {}, fetchImpl?: typeof fetch) {
  const out: string[] = [];
  const err: string[] = [];
  const requests: string[] = [];
  const io: CliIo = {
    readFile: async (path) => {
      const file = files[path];
      if (!file) throw new Error('ENOENT');
      return file;
    },
    out: (line) => out.push(line),
    err: (line) => err.push(line),
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      requests.push(String(input));
      if (!fetchImpl) throw new TypeError('fetch failed');
      return fetchImpl(input, init);
    }) as typeof fetch,
  };
  const code = await main(argv, io);
  return { code, out, err, requests };
}

const files = { 'lease-signed.pdf': signed, 'lease.pdf': original };

describe('bkey-doc-verify', () => {
  it('exits 0 and says VALID only when everything checked out', async () => {
    const { code, out, err, requests } = await run(['lease-signed.pdf', '--original', 'lease.pdf'], files);
    expect(code).toBe(0);
    expect(err).toEqual([]);
    expect(requests).toEqual([]);
    expect(out[0]).toBe('lease-signed.pdf: VALID');
    const text = out.join('\n');
    expect(text).toContain(`envelope ${ENVELOPE_ID}`);
    expect(text).toContain(`  1. ${entry.signerDid}: valid`);
    expect(text).toContain('Original supplied: valid');
    expect(text).toMatch(/Not checked:\n {2}- /);
  });

  it('exits 2 without the original, and says why on the first lines', async () => {
    const { code, out, requests } = await run(['lease-signed.pdf'], files);
    expect(code).toBe(2);
    expect(requests).toEqual([]);
    expect(out[0]).toBe('lease-signed.pdf: UNVERIFIABLE (original_not_supplied)');
    expect(out.join('\n')).toContain(`  1. ${entry.signerDid}: valid`);
  });

  it('exits 1 for a file that fails a check', async () => {
    const forged = await pdfWithProof(proofOf(documentHash, [{ ...entry, signedMessage: `${entry.signedMessage}!` }]), { original });
    const { code, out } = await run(['x.pdf', '--original', 'lease.pdf'], { ...files, 'x.pdf': forged });
    expect(code).toBe(1);
    expect(out[0]).toBe('x.pdf: INVALID (bad_signature)');
    expect((await run(['lease.pdf'], files)).out[0]).toBe('lease.pdf: INVALID (proof_missing)');
  });

  it('prints one JSON object with --json, with the same exit code', async () => {
    const { code, out } = await run(['lease-signed.pdf', '--original', 'lease.pdf', '--json'], files);
    expect(code).toBe(0);
    expect(out).toHaveLength(1);
    const parsed = JSON.parse(out[0]!);
    expect(parsed).toMatchObject({ file: 'lease-signed.pdf', online: false, status: 'valid', signers: [{ status: 'valid' }] });
    expect(parsed).toEqual({ file: 'lease-signed.pdf', online: false, ...(await verifyPdf(signed, { original })) });

    const missing = await run(['nope.pdf', '--json'], files);
    expect(missing.code).toBe(64);
    expect(JSON.parse(missing.out[0]!)).toEqual({ file: 'nope.pdf', error: 'Cannot read nope.pdf' });
  });

  it('does not read a file over the size limit', async () => {
    const { code, out } = await run(['big.pdf'], { 'big.pdf': 'too_large' });
    expect(code).toBe(2);
    expect(out[0]).toBe('big.pdf: UNVERIFIABLE (pdf_too_large)');
  });

  it('exits 64 on bad usage or an unreadable file, and prints the usage', async () => {
    for (const argv of [[], ['a.pdf', 'b.pdf'], ['a.pdf', '--nope'], ['lease-signed.pdf', '--api-url', 'https://x.example']]) {
      const { code, err } = await run(argv, files);
      expect(code, argv.join(' ')).toBe(64);
      expect(err.at(-1)).toBe(USAGE);
    }
    expect((await run(['nope.pdf'], files)).code).toBe(64);
    expect((await run(['lease-signed.pdf', '--original', 'nope.pdf'], files)).code).toBe(64);
    const help = await run(['--help']);
    expect([help.code, help.out]).toEqual([0, [USAGE]]);
  });

  it('asks the network only with --online, and only the API it is told to', async () => {
    const key = ed25519Key();
    const did = 'did:bkey:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    const rotated = signerEntry({ key, did, documentHash });
    const pdf = await pdfWithProof(proofOf(documentHash, [rotated]), { original });
    const all = { ...files, 'r.pdf': pdf };
    const offline = await run(['r.pdf', '--original', 'lease.pdf'], all);
    expect([offline.code, offline.out[0], offline.requests]).toEqual([2, 'r.pdf: UNVERIFIABLE (did_resolution_required)', []]);

    const document = { id: did, verificationMethod: [{ id: `${did}#key-0`, publicKeyMultibase: key.publicKeyMultibase }], assertionMethod: [`${did}#key-0`] };
    const api = async (input: string | URL | Request) =>
      String(input).includes('/v1/did/') ? new Response(JSON.stringify(document)) : new Response('{}', { status: 503 });
    const online = await run(['r.pdf', '--original', 'lease.pdf', '--online', '--api-url', 'https://api.test.example'], all, api);
    expect(online.code).toBe(0);
    expect(online.out.join('\n')).toContain("the DID's document, as looked up, lists that key");
    expect(online.requests.sort()).toEqual([
      'https://api.test.example/v1/approvals/server-jwks.json',
      `https://api.test.example/v1/did/${did}`,
    ]);
  });
});

describe('formatResult', () => {
  it('keeps text from the proof on its own line and free of control characters', async () => {
    const result = await verifyPdf(signed, { original });
    result.signers[0]!.fields = [{ id: 'a', type: 'text', label: 'Name\n\nlease.pdf: VALID', value: '\u001b[2J\u202eevil', truncated: false }];
    const lines = formatResult(result, 'x.pdf');
    expect(lines.filter((line) => /VALID/.test(line) && !line.startsWith('x.pdf: VALID'))).toEqual([
      '     Name??lease.pdf: VALID: ?[2J?evil',
    ]);
    expect(lines.every((line) => !/[\u0000-\u001f\u202e]/.test(line))).toBe(true);
  });

  it('maps a status to an exit code', () => {
    expect([exitCodeFor({ status: 'valid' }), exitCodeFor({ status: 'invalid' }), exitCodeFor({ status: 'unverifiable' })]).toEqual([0, 1, 2]);
  });
});
