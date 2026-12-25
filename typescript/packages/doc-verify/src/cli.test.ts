// copyright © 2026 bkey inc. all rights reserved.

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ed25519Key } from '../test/keys.js';
import { ENVELOPE_ID, proofOf, sha256, signerEntry } from '../test/proofs.js';
import { blankPdf, pdfWithProof } from '../test/support.js';
import { main, nodeIo, USAGE, type CliIo } from './cli.js';
import { exitCodeFor, formatResult, jsonLine, printable } from './format.js';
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
    expect(out[0]).toBe('lease-signed.pdf: VALID for these keys');
    expect(out[1]).toBe('  Not confirmed: that BKey issued this file, or who holds each key. Compare each DID with one the signer gave you, or pass --signer.');
    const text = out.join('\n');
    expect(text).toContain(`envelope ${ENVELOPE_ID}`);
    expect(text).toContain(`  1. ${entry.signerDid}: valid`);
    expect(text).toContain('Original supplied: valid');
    expect(text).toMatch(/Not checked:\n {2}- /);
  });

  it('holds the signers to --signer: 0 when they are the DIDs named, not 0 for anyone else', async () => {
    const base = ['lease-signed.pdf', '--original', 'lease.pdf'];
    const named = await run([...base, '--signer', entry.signerDid], files);
    expect([named.code, named.out[0]]).toEqual([0, 'lease-signed.pdf: VALID, signed by the DIDs you named']);
    expect(named.out[1]).toBe('  Every signer is one you named, and each DID you named signed. Not confirmed: that BKey issued this file, or who holds each DID; that rests on where you got the DID.');
    expect(named.out.join('\n')).not.toContain('pass --signer.');

    const stranger = `did:bkey:${ed25519Key().publicKeyMultibase}`;
    const other = await run([...base, '--signer', stranger], files);
    expect([other.code, other.out[0]]).toEqual([1, 'lease-signed.pdf: INVALID (expected_signer_missing)']);
    expect(other.out.join('\n')).toContain(`  1. ${entry.signerDid}: unverifiable (signer_not_expected)`);
    // Given twice: both must have signed.
    const both = await run([...base, '--signer', entry.signerDid, '--signer', stranger, '--json'], files);
    expect(both.code).toBe(1);
    expect(JSON.parse(both.out[0]!)).toMatchObject({ reason: 'expected_signer_missing', expectedSigners: [entry.signerDid, stranger], signers: [{ status: 'valid' }] });

    for (const bad of ['Anna', 'did:bkey:', 'did:bkey:z6 Mk']) {
      const { code, err } = await run([...base, '--signer', bad], files);
      expect([code, err[0], err.at(-1)], bad).toEqual([64, '--signer takes a DID, such as did:bkey:z6Mk...', USAGE]);
    }
    expect((await run([...base, '--signer'], files)).code).toBe(64);
    const big = await run(['big.pdf', '--signer', stranger, '--json'], { 'big.pdf': 'too_large' });
    expect(JSON.parse(big.out[0]!)).toMatchObject({ reason: 'pdf_too_large', expectedSigners: [stranger] });
  });

  it('exits 2 without the original, and says why on the first lines', async () => {
    const { code, out, requests } = await run(['lease-signed.pdf'], files);
    expect(code).toBe(2);
    expect(requests).toEqual([]);
    expect(out[0]).toBe('lease-signed.pdf: UNVERIFIABLE (original_not_supplied)');
    expect(out.join('\n')).toContain(`  1. ${entry.signerDid}: valid`);
  });

  it('exits 1 for a file that fails a check', async () => {
    const forged = await pdfWithProof(proofOf(documentHash, [{ ...entry, signedMessage: entry.signedMessage.replace('Lease', 'Loan') }]), { original });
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

describe('--online, when a request fails', () => {
  const guest = { assurance: 'email_link', signerId: 'guest-1', signerDid: null, typedName: 'Ben Guest', attestationJws: 'a.b.c' };
  const all = async () => ({ ...files, 'g.pdf': await pdfWithProof(proofOf(documentHash, [entry, guest]), { original }) });

  it('says the keys could not be fetched, in text and in JSON, instead of that none were given', async () => {
    const down = async () => new Response('down', { status: 503 });
    const text = await run(['g.pdf', '--original', 'lease.pdf', '--online'], await all(), down);
    expect(text.code).toBe(2);
    expect(text.out[0]).toBe('g.pdf: UNVERIFIABLE (server_key_fetch_failed)');
    expect(text.out.join('\n')).toContain("BKey's public keys could not be fetched from https://api.bkey.id (https://api.bkey.id answered 503)");
    expect(text.out.join('\n')).not.toContain('No serverKeys were given');

    const json = await run(['g.pdf', '--original', 'lease.pdf', '--online', '--json'], await all());
    const parsed = JSON.parse(json.out[0]!);
    expect(json.code).toBe(2);
    expect(parsed).toMatchObject({ online: true, status: 'unverifiable', reason: 'server_key_fetch_failed' });
    expect(parsed.signers.map((s: { reason?: string }) => s.reason)).toEqual([undefined, 'server_key_fetch_failed']);
    expect(parsed.notChecked[0]).toMatchObject({ code: 'server_keys_fetch_failed' });

    // Offline, the same file says what is true there: no keys were given.
    const offline = await run(['g.pdf', '--original', 'lease.pdf'], await all());
    expect(offline.out[0]).toBe('g.pdf: UNVERIFIABLE (server_key_required)');
  });

  it('refuses an --api-url it would not fetch from, before reading or asking anything', async () => {
    for (const url of ['http://api.example', 'not a url', 'https://user:pass@api.example']) {
      const { code, err, requests } = await run(['lease-signed.pdf', '--online', '--api-url', url], files);
      expect([code, requests], url).toEqual([64, []]);
      expect(err[0]).toContain('--api-url must be an HTTPS URL');
    }
  });
});

describe('reading a file from disk', () => {
  it('reads through one handle, never past the limit, and only a regular file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'bkey-doc-verify-'));
    try {
      const path = join(dir, 'a.pdf');
      writeFileSync(path, 'x'.repeat(100));
      expect(Buffer.from((await nodeIo.readFile(path, 100)) as Uint8Array).toString()).toBe('x'.repeat(100));
      expect(await nodeIo.readFile(path, 99)).toBe('too_large');
      writeFileSync(path, '');
      expect(await nodeIo.readFile(path, 10)).toHaveLength(0);
      await expect(nodeIo.readFile(dir, 100)).rejects.toThrow();
      await expect(nodeIo.readFile(join(dir, 'nope.pdf'), 100)).rejects.toThrow();
      expect(await main([dir], { ...nodeIo, out: () => {}, err: () => {} })).toBe(64);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('formatResult', () => {
  it('lets nothing from the file act on the terminal: every control and format character', async () => {
    // Bidi marks, embeddings, overrides and isolates; zero-width characters;
    // the byte order mark; a tag character; C0, DEL and C1; line separators;
    // half of a surrogate pair.
    const unseen = [
      0x200e, 0x200f, 0x061c, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
      0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x00ad, 0xe0001, 0x00, 0x07, 0x08, 0x09, 0x0a, 0x0d, 0x1b,
      0x7f, 0x85, 0x9b, 0x2028, 0x2029, 0xd83d,
    ];
    for (const code of unseen) {
      const char = String.fromCodePoint(code);
      const hex = code.toString(16);
      expect(printable(`a${char}b`), hex).toBe('a?b');
      const line = jsonLine({ v: `a${char}b` });
      expect(line, hex).toMatch(/^\{"v":"a(\\[a-z]|\\u[0-9a-f]{4}){1,2}b"\}$/);
      // lone surrogates aside, the JSON still holds the same text
      expect(JSON.parse(line).v, hex).toBe(`a${char}b`);
    }
    // Indented JSON keeps its own line breaks and still parses.
    const indented = jsonLine({ a: 'x\ny\u202e', b: [1] }, 2);
    expect(indented.split('\n')).toHaveLength(6);
    expect(indented).not.toMatch(/\p{Cf}/u);
    expect(JSON.parse(indented)).toEqual({ a: 'x\ny\u202e', b: [1] });
    expect(printable('Zo\u00eb \u2713 \u4e2d\u6587 \ud83d\ude00')).toBe('Zo\u00eb \u2713 \u4e2d\u6587 \ud83d\ude00');

    // In a detail sentence too: a DID from the proof is quoted in it.
    const key = ed25519Key();
    const did = `did:web:example.com:\u200f\u202e${'x'.repeat(300)}`;
    const result = await verifyPdf(await pdfWithProof(proofOf(documentHash, [signerEntry({ key, did, documentHash })]), { original }), { original });
    expect(result.reason).toBe('did_resolution_required');
    const lines = formatResult(result, 'x\u202e.pdf');
    expect(lines[0]).toBe('x?.pdf: UNVERIFIABLE (did_resolution_required)');
    expect(lines.join('\n')).not.toMatch(/[\p{Cf}]/u);
    expect(lines.every((line) => !/[\p{Cc}\p{Cf}]/u.test(line))).toBe(true);
    // ...and the DID is cut short in the sentence, not printed at any length.
    expect(lines[1]!.length).toBeLessThan(500);
  });


  it('keeps text from the proof on its own line and free of control characters', async () => {
    const result = await verifyPdf(signed, { original });
    result.signers[0]!.fields = [{ id: 'a', type: 'text', label: 'Name\n\nlease.pdf: VALID', value: '\u001b[2J\u202eevil', truncated: false }];
    const lines = formatResult(result, 'x.pdf');
    expect(lines.filter((line) => /VALID/.test(line) && !line.startsWith('x.pdf: VALID'))).toEqual([
      '     Name??lease.pdf: VALID: ?[2J?evil',
    ]);
    expect(lines.every((line) => !/[\u0000-\u001f\u202e]/.test(line))).toBe(true);
  });

  it('is invalid for a sound proof of another envelope than the one asked about', async () => {
    const same = await verifyPdf(signed, { original, envelopeId: ENVELOPE_ID.toUpperCase() });
    expect(same.status).toBe('valid');
    const other = await verifyPdf(signed, { original, envelopeId: '11111111-1111-4111-8111-111111111111' });
    expect([other.status, other.reason]).toEqual(['invalid', 'envelope_mismatch']);
    expect(other.signers[0]!.status).toBe('valid');
    expect(formatResult(other, 'x.pdf')[0]).toBe('x.pdf: INVALID (envelope_mismatch)');
  });

  it('maps a status to an exit code', () => {
    expect([exitCodeFor({ status: 'valid' }), exitCodeFor({ status: 'invalid' }), exitCodeFor({ status: 'unverifiable' })]).toEqual([0, 1, 2]);
  });
});
