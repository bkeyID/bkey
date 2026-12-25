// copyright © 2026 bkey inc. all rights reserved.
//
// A signer who signed from an email link has no key. The proof holds BKey's
// signed record of the signing instead: a JWS made here with node:crypto, in
// the shape of bkey-id-backend src/modules/doc-signing/guest.ts
// `buildGuestAttestationPayload` and `signServerJws`.

import { createSign, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ENVELOPE_ID, proofOf, sha256, signerEntry } from '../test/proofs.js';
import { blankPdf, fixtureJson, pdfWithProof } from '../test/support.js';
import type { ServerKey } from './attestation.js';
import type { FieldValuesInput } from './fields.js';
import type { VerifyOptions, VerifyResult } from './types.js';
import { formatResult } from './format.js';
import { verifyPdf } from './verify.js';

const original = await blankPdf();
const documentHash = sha256(original);
const SIGNER_ID = '0b9f3c2e-6a51-4d0e-9c1b-2f7a8e5d4c31';
const EMAIL = 'Ben.Guest@Example.test';

function serverKey(kid: string, bits = 2048): { privateKey: KeyObject; jwk: ServerKey } {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: bits });
  return { privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' } as ServerKey };
}
const server = serverKey('server-2026-12');

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
function jws(payload: object, header: object = {}, key = server.privateKey): string {
  const head = b64({ alg: 'RS256', kid: 'server-2026-12', typ: 'bkey-docsign-guest+jws', ...header });
  const signed = `${head}.${b64(payload)}`;
  return `${signed}.${createSign('RSA-SHA256').update(signed).sign(key).toString('base64url')}`;
}

const record = (overrides: object = {}) => ({
  signingRequestBundleId: ENVELOPE_ID,
  signerId: SIGNER_ID,
  documentHash,
  signerEmailSha256: sha256('ben.guest@example.test'),
  typedName: 'Ben Guest',
  consentVersion: '2026-12-v1',
  consentTextSha256: sha256('consent'),
  method: 'email_link',
  linkTokenSha256: sha256('token'),
  ipSource: 'site',
  userAgentSha256: null,
  signedAt: '2026-12-22T17:05:00.000Z',
  ...overrides,
});

const guest = (attestationJws: unknown, overrides: object = {}) => ({
  assurance: 'email_link',
  signerId: SIGNER_ID,
  signerDid: null,
  signerEmail: EMAIL,
  typedName: 'Ben Guest',
  signatureType: 'BKeyEmailLinkAttestation2026',
  attestationJws,
  // Part of the file being checked. Nothing may be fetched from it.
  verificationKeyUrl: 'https://attacker.example/keys.json',
  signedAt: '2026-12-22T17:05:00.000Z',
  ...overrides,
});

const brief = (r: VerifyResult) => [r.status, r.reason, r.signers.map((s) => `${s.status}:${s.reason ?? '-'}`)];
async function check(signers: Record<string, unknown>[], options: VerifyOptions = { serverKeys: [server.jwk] }) {
  const pdf = await pdfWithProof(proofOf(documentHash, signers), { original });
  return verifyPdf(pdf, { original, ...options });
}

let fetched: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetched = vi.fn(() => Promise.reject(new Error('the verifier must not fetch')));
  vi.stubGlobal('fetch', fetched);
});
afterEach(() => {
  expect(fetched).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});

describe('a signer who signed from an email link', () => {
  it("is valid on BKey's record, checked with keys the caller supplied, and says so", async () => {
    const result = await check([signerEntry({ documentHash, signerId: 'with-key' }), guest(jws(record()))]);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
    expect(result.signers[1]).toMatchObject({ assurance: 'email_link', typedName: 'Ben Guest', keyBinding: null, signerDid: null });
    expect(result.checked.map((c) => c.code)).toContain('server_attestation');
    expect(result.notChecked.map((c) => c.code)).toContain('email_link_signer');
  });

  it('never reads as a bare VALID: the first line says what the answer rests on, with keys, with records, or with both', async () => {
    const withKey = signerEntry({ documentHash, signerId: 'with-key' });
    const first = async (signers: Record<string, unknown>[]) => formatResult(await check(signers), 'x.pdf');
    const keys = await first([withKey]);
    const mixed = await first([withKey, guest(jws(record()))]);
    const records = await first([guest(jws(record()))]);
    expect([keys[0], mixed[0], records[0]]).toEqual(['x.pdf: VALID for these keys', "x.pdf: VALID for these keys and BKey's records", "x.pdf: VALID by BKey's records"]);
    const said = "  No signer here holds a key: BKey's signed records, not a signature of the signer's own, say who signed. They were checked with the BKey keys supplied (with --online, fetched from the BKey API named) and rest on BKey's word. Not confirmed: that BKey issued this file.";
    expect(records[1]).toBe(said);
    expect(mixed.slice(1, 3)).toEqual([keys[1], said]);
    expect(keys).not.toContain(said);
    for (const lines of [keys, mixed, records]) expect(lines[0]).not.toMatch(/VALID$/);
  });

  it('is unverifiable without the keys, or with keys that are not the one used', async () => {
    const entry = guest(jws(record()));
    expect(brief(await check([entry], {}))).toEqual(['unverifiable', 'server_key_required', ['unverifiable:server_key_required']]);
    expect(brief(await check([entry], { serverKeys: [] }))).toEqual(['unverifiable', 'server_key_not_found', ['unverifiable:server_key_not_found']]);
    const other = serverKey('server-2027-01').jwk;
    expect((await check([entry], { serverKeys: [other] })).reason).toBe('server_key_not_found');
  });

  it("is invalid when the record's signature does not verify", async () => {
    const forger = serverKey('server-2026-12');
    const good = jws(record());
    const [head, , tail] = good.split('.') as [string, string, string];
    const reasons = async (attestation: unknown, keys = [server.jwk]) => (await check([guest(attestation)], { serverKeys: keys })).reason;
    // Signed by someone else under BKey's key id.
    expect(await reasons(jws(record(), {}, forger.privateKey))).toBe('bad_attestation');
    // The payload swapped under a real signature.
    expect(await reasons(`${head}.${b64(record({ typedName: 'Someone Else' }))}.${tail}`)).toBe('bad_attestation');
    expect(await reasons(jws(record(), { alg: 'none' }))).toBe('bad_attestation');
    expect(await reasons(jws(record(), { alg: 'HS256' }))).toBe('bad_attestation');
    expect(await reasons(jws(record(), { typ: 'JWT' }))).toBe('bad_attestation');
    expect(await reasons(jws(record(), { crit: ['x'] }))).toBe('bad_attestation');
    expect(await reasons(`${head}.${b64(record())}.`)).toBe('bad_attestation');
    expect(await reasons('not.a.jws')).toBe('bad_attestation');
    expect(await reasons(null)).toBe('bad_attestation');
  });

  it('tries every key with the record\'s key id, whichever comes first', async () => {
    const entry = guest(jws(record()));
    const sameId = serverKey('server-2026-12').jwk;
    const notRsa = { kty: 'EC', kid: 'server-2026-12', crv: 'P-256', x: 'AA', y: 'AA' } as ServerKey;
    for (const keys of [[sameId, server.jwk], [server.jwk, sameId], [notRsa, server.jwk], [notRsa, sameId, server.jwk]]) {
      expect(brief(await check([entry], { serverKeys: keys }))).toEqual(['valid', undefined, ['valid:-']]);
    }
    // A key under that id that does not verify it, and none that does: invalid.
    expect((await check([entry], { serverKeys: [notRsa, sameId] })).reason).toBe('bad_attestation');
  });

  it('is unverifiable, not invalid, when nothing could be checked with the keys given', async () => {
    const entry = guest(jws(record()));
    const unusable = async (keys: ServerKey[]) => brief(await check([entry], { serverKeys: keys }));
    const expected = ['unverifiable', 'server_key_unusable', ['unverifiable:server_key_unusable']];
    expect(await unusable([{ kty: 'EC', kid: 'server-2026-12' } as ServerKey])).toEqual(expected);
    // A key too short to trust, even when it did sign the record.
    const weak = serverKey('server-2026-12', 1024);
    expect(brief(await check([guest(jws(record(), {}, weak.privateKey))], { serverKeys: [weak.jwk] }))).toEqual(expected);
    // No WebCrypto, as on a page not served over HTTPS.
    const real = globalThis.crypto;
    vi.stubGlobal('crypto', { getRandomValues: real.getRandomValues.bind(real) });
    try {
      expect(await unusable([server.jwk])).toEqual(expected);
    } finally {
      vi.stubGlobal('crypto', real);
    }
    expect(await unusable([server.jwk])).toEqual(['valid', undefined, ['valid:-']]);
  });

  it('is invalid when the record is for another envelope, signer, document or address', async () => {
    const mismatches = [
      record({ signingRequestBundleId: 'another' }),
      record({ signerId: 'another' }),
      record({ documentHash: 'c'.repeat(64) }),
      record({ method: 'in_person' }),
      record({ signerEmailSha256: sha256('someone.else@example.test') }),
      record({ typedName: undefined }),
    ];
    for (const payload of mismatches) {
      expect(brief(await check([guest(jws(payload))]))).toEqual(['invalid', 'attestation_mismatch', ['invalid:attestation_mismatch']]);
    }
    // An entry whose address was cleared is not compared by address, nor is an
    // empty one, as the server skips it.
    const gone = jws(record({ signerEmailSha256: sha256('gone@example.test') }));
    expect((await check([guest(gone, { signerEmail: undefined })])).status).toBe('valid');
    expect((await check([guest(gone, { signerEmail: '' })])).status).toBe('valid');
  });

  it("shows no DID, key or time from the entry, only the record's", async () => {
    const forged = guest(jws(record()), {
      signerDid: 'did:bkey:z6MkCEO',
      verificationMethod: 'did:bkey:z6MkCEO#k1',
      signedAt: '1999-01-01T00:00:00Z',
    });
    const valid = await check([forged]);
    expect(brief(valid)).toEqual(['valid', undefined, ['valid:-']]);
    expect(valid.signers[0]).toMatchObject({ signerDid: null, verificationMethod: null, signedAt: '2026-12-22T17:05:00.000Z' });
    // Nor when the record could not be checked.
    for (const options of [{}, { serverKeys: [] }]) {
      const unchecked = await check([forged], options);
      expect(unchecked.signers[0]).toMatchObject({ status: 'unverifiable', signerDid: null, verificationMethod: null, signedAt: null });
    }
  });

  it('checks their answers against the hash in the record', async () => {
    const vectors = fixtureJson<{ cases: { name: string; input: FieldValuesInput; hash: string }[] }>(
      'doc-signing-field-values-hash-v2.json',
    );
    const { input, hash } = vectors.cases.find((c) => c.name === 'one_text')!;
    const answers = { fieldValuesHash: hash, fieldValuesSalt: input.salt, fields: input.fields };
    const signed = jws(record({ fieldValuesHash: hash }));
    const good = await check([guest(signed, answers)]);
    expect(brief(good)).toEqual(['valid', undefined, ['valid:-']]);
    expect(good.signers[0]!.fields).toEqual([{ ...input.fields[0], truncated: false }]);

    const changed = { ...answers, fields: [{ ...input.fields[0]!, value: 'Acme Ltd' }] };
    expect((await check([guest(signed, changed)])).reason).toBe('field_values_mismatch');
    // Answers shown, but the record names no hash for them.
    expect((await check([guest(jws(record()), answers)])).reason).toBe('field_values_mismatch');
  });
});
