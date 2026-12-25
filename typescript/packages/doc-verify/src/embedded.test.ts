// copyright © 2026 bkey inc. all rights reserved.
//
// A signer who signed from an embedded link: one the sender's own product
// showed them. Nobody showed control of a mailbox or of a key; the sender
// vouches for who signed and BKey did not check. The proof holds BKey's
// signed record of the signing, of a kind of its own: `typ`
// `bkey-docsign-embedded+jws`, `method` `embedded_sender_vouched`, and
// `vouchedBy`. Made here with node:crypto in the shape of bkey-id-backend
// src/modules/doc-signing/guest.ts `buildGuestAttestationPayload` and
// pdf-worker.ts `EmbeddedSignerProof` (its pull request 1158).

import { createSign, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ENVELOPE_ID, proofOf, sha256, signerEntry } from '../test/proofs.js';
import { blankPdf, fixtureJson, pdfWithProof } from '../test/support.js';
import { EMBEDDED_ATTESTATION_TYP, GUEST_ATTESTATION_TYP, type ServerKey } from './attestation.js';
import { main, type CliIo } from './cli.js';
import type { FieldValuesInput } from './fields.js';
import { formatResult } from './format.js';
import type { VerifyOptions, VerifyResult } from './types.js';
import { verifyPdf } from './verify.js';

const original = await blankPdf();
const documentHash = sha256(original);
const SIGNER_ID = '5d1c7a90-3b2e-4f6a-8c4d-9e0f1a2b3c4d';
const SENDER = 'Olive Owner';
const STATEMENT = 'Identified by Olive Owner, not by BKey';

function serverKey(kid: string): { privateKey: KeyObject; jwk: ServerKey } {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' } as ServerKey };
}
const server = serverKey('server-2026-12');

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
function jws(payload: object, header: object = {}, key = server.privateKey): string {
  const head = b64({ alg: 'RS256', kid: 'server-2026-12', typ: EMBEDDED_ATTESTATION_TYP, ...header });
  const signed = `${head}.${b64(payload)}`;
  return `${signed}.${createSign('RSA-SHA256').update(signed).sign(key).toString('base64url')}`;
}

const record = (overrides: object = {}) => ({
  signingRequestBundleId: ENVELOPE_ID,
  signerId: SIGNER_ID,
  documentHash,
  signerEmailSha256: sha256('ben@example.test'),
  typedName: 'Ben Typed',
  consentVersion: '2026-12-v1',
  consentTextSha256: sha256('consent'),
  method: 'embedded_sender_vouched',
  vouchedBy: SENDER,
  linkTokenSha256: sha256('token'),
  ipSource: 'site',
  userAgentSha256: null,
  signedAt: '2026-12-22T17:05:00.000Z',
  ...overrides,
});

/** The proof entry the server writes for such a signer. */
const embedded = (attestationJws: unknown, overrides: object = {}) => ({
  assurance: 'embedded_sender_vouched',
  signerId: SIGNER_ID,
  signerDid: null,
  signerEmail: 'ben@example.test',
  typedName: 'Ben Typed',
  identifiedBy: SENDER,
  identityStatement: STATEMENT,
  signatureType: 'BKeyGuestEmbedded2026',
  attestationJws,
  verificationKeyUrl: 'https://attacker.example/keys.json',
  signedAt: '2026-12-22T17:05:00.000Z',
  ...overrides,
});

const brief = (r: VerifyResult) => [r.status, r.reason, r.signers.map((s) => `${s.status}:${s.reason ?? '-'}`)];
async function check(signers: Record<string, unknown>[], options: VerifyOptions = { serverKeys: [server.jwk] }) {
  const pdf = await pdfWithProof(proofOf(documentHash, signers), { original });
  return verifyPdf(pdf, { original, ...options });
}
const reasonOf = async (entry: Record<string, unknown>) => brief(await check([entry]));

let fetched: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetched = vi.fn(() => Promise.reject(new Error('the verifier must not fetch')));
  vi.stubGlobal('fetch', fetched);
});
afterEach(() => {
  expect(fetched).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});

describe('a signer the sender vouched for', () => {
  it("is checked on BKey's record of its own kind, and is reported as identified by the sender, not by BKey", async () => {
    const withKey = signerEntry({ documentHash, signerId: 'with-key' });
    const result = await check([withKey, embedded(jws(record()))]);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
    expect(result.signers[1]).toMatchObject({
      assurance: 'embedded_sender_vouched',
      typedName: 'Ben Typed',
      identifiedBy: SENDER,
      identityStatement: STATEMENT,
      signerDid: null,
      verificationMethod: null,
      keyBinding: null,
      signedAt: '2026-12-22T17:05:00.000Z',
    });
    // A signer with a key carries neither member.
    expect('identityStatement' in result.signers[0]!).toBe(false);
    expect('identifiedBy' in result.signers[0]!).toBe(false);
    expect(result.checked.map((c) => c.code)).toContain('sender_vouched_attestation');
    expect(result.notChecked.map((c) => c.code)).toContain('sender_vouched_signer');
    // Never as an email link.
    expect(result.checked.map((c) => c.code)).not.toContain('server_attestation');
    expect(result.notChecked.map((c) => c.code)).not.toContain('email_link_signer');
  });

  it('says so in the text, under the answer and beside the name, and never calls it an email link or a key', async () => {
    const withKey = signerEntry({ documentHash, signerId: 'with-key' });
    const lines = formatResult(await check([withKey, embedded(jws(record()))]), 'lease-signed.pdf');
    expect(lines[0]).toBe("lease-signed.pdf: VALID for these keys and BKey's records");
    expect(lines[2]).toMatch(/^ {2}Not confirmed: that BKey issued this file, or who holds each key\./);
    expect(lines[1]).toBe('  1 of the 2 signers was identified by the sender, not by BKey.');
    expect(lines).toContain('  2. Ben Typed (identified by Olive Owner, not by BKey): valid');
    const at = lines.indexOf('  2. Ben Typed (identified by Olive Owner, not by BKey): valid');
    expect(lines.slice(at + 1, at + 3)).toEqual([
      "     BKey's signed record of the signing checks. This signer has no key of their own.",
      "     The sender's own product gave this signer the link. The sender vouches for who they were; BKey did not check, and nobody showed control of a mailbox or of a key.",
    ]);
    const text = lines.join('\n');
    expect(text).not.toMatch(/email link|email-link/);
    expect(text).not.toContain('Their own key signed; the DID is named after that key.\n     The sender');
    // The signer with a key reads as before.
    expect(lines).toContain(`  1. ${withKey.signerDid}: valid`);
  });

  it('says so in the JSON the command prints', async () => {
    const files: Record<string, Uint8Array> = {
      'signed.pdf': await pdfWithProof(proofOf(documentHash, [embedded(jws(record()))]), { original }),
      'original.pdf': original,
    };
    const out: string[] = [];
    const io: CliIo = { readFile: async (path) => files[path]!, out: (line) => out.push(line), err: (line) => out.push(line) };
    // No keys were given: nothing was fetched, and it still says who identified the signer.
    expect(await main(['signed.pdf', '--original', 'original.pdf', '--json'], io)).toBe(2);
    const printed = JSON.parse(out[0]!);
    expect(printed.signers[0]).toMatchObject({
      status: 'unverifiable',
      reason: 'server_key_required',
      assurance: 'embedded_sender_vouched',
      identifiedBy: null,
      identityStatement: 'Identified by the sender, not by BKey',
    });
    expect(printed.notChecked.map((c: { code: string }) => c.code)).toContain('sender_vouched_signer');
  });

  it("is unverifiable without BKey's keys, and still says the sender identified them: by the record's word only", async () => {
    // The entry's own word for the sender is unsigned and is never shown.
    const entry = embedded(jws(record()), { identifiedBy: 'BKey', identityStatement: 'Verified by BKey' });
    for (const options of [{}, { serverKeys: [] }, { serverKeys: [serverKey('server-2027-01').jwk] }]) {
      const result = await check([entry], options);
      expect(result.status).toBe('unverifiable');
      expect(result.signers[0]).toMatchObject({
        status: 'unverifiable',
        identifiedBy: null,
        identityStatement: 'Identified by the sender, not by BKey',
        typedName: null,
        signedAt: null,
      });
      expect(result.notChecked.map((c) => c.code)).toContain('sender_vouched_signer');
      expect(result.checked.map((c) => c.code)).not.toContain('sender_vouched_attestation');
      const text = formatResult(result).join('\n');
      expect(text).toContain('A signer (identified by the sender, not by BKey): unverifiable');
      expect(text).not.toContain('Verified by BKey');
    }
    expect((await check([entry], {})).reason).toBe('server_key_required');
    expect((await check([entry], { serverKeys: [] })).reason).toBe('server_key_not_found');
  });
});

describe('the two kinds of record never pass for each other', () => {
  const emailLink = (attestationJws: unknown) => ({
    assurance: 'email_link',
    signerId: SIGNER_ID,
    signerDid: null,
    signerEmail: 'ben@example.test',
    typedName: 'Ben Typed',
    attestationJws,
  });
  const emailRecord = () => {
    const { vouchedBy: _vouchedBy, ...rest } = record({ method: 'email_link' });
    return rest;
  };

  it('refuses an entry that says sender-vouched over an email-link record', async () => {
    // A real email-link record, whole.
    expect(await reasonOf(embedded(jws(emailRecord(), { typ: GUEST_ATTESTATION_TYP })))).toEqual(['invalid', 'bad_attestation', ['invalid:bad_attestation']]);
    // The right `typ`, the wrong `method` inside.
    expect(await reasonOf(embedded(jws(emailRecord())))).toEqual(['invalid', 'attestation_mismatch', ['invalid:attestation_mismatch']]);
    // The right `method`, the wrong `typ`.
    expect(await reasonOf(embedded(jws(record(), { typ: GUEST_ATTESTATION_TYP })))).toEqual(['invalid', 'bad_attestation', ['invalid:bad_attestation']]);
  });

  it('refuses an entry that says email link over a sender-vouched record: it cannot be dressed up', async () => {
    expect(await reasonOf(emailLink(jws(record())))).toEqual(['invalid', 'bad_attestation', ['invalid:bad_attestation']]);
    expect(await reasonOf(emailLink(jws(record(), { typ: GUEST_ATTESTATION_TYP })))).toEqual(['invalid', 'attestation_mismatch', ['invalid:attestation_mismatch']]);
    // And an email-link record still passes as what it is.
    const honest = await check([emailLink(jws(emailRecord(), { typ: GUEST_ATTESTATION_TYP }))]);
    expect(brief(honest)).toEqual(['valid', undefined, ['valid:-']]);
    expect('identityStatement' in honest.signers[0]!).toBe(false);
  });

  it('refuses an entry that says the signer has a key, or says nothing, over such a record', async () => {
    const { assurance: _assurance, ...silent } = embedded(jws(record()));
    expect(await reasonOf(silent)).toEqual(['invalid', 'no_signature', ['invalid:no_signature']]);
    expect(await reasonOf(embedded(jws(record()), { assurance: 'device_key' }))).toEqual(['invalid', 'no_signature', ['invalid:no_signature']]);
  });
});

describe('a kind of signer this package does not know', () => {
  it('fails closed: unverifiable, never checked as a kind it does know', async () => {
    for (const assurance of ['embedded', 'embedded_link', 'sender_vouched', 'EMBEDDED_SENDER_VOUCHED', 'embedded_sender_vouched ', 'notary', '', null, 3]) {
      for (const attestation of [jws(record()), jws(record({ method: 'email_link' }), { typ: GUEST_ATTESTATION_TYP })]) {
        const result = await check([embedded(attestation, { assurance })]);
        expect([assurance, ...brief(result)]).toEqual([assurance, 'unverifiable', 'assurance_unknown', ['unverifiable:assurance_unknown']]);
        expect(result.signers[0]!.typedName).toBeNull();
        expect('identityStatement' in result.signers[0]!).toBe(false);
      }
    }
  });
});

describe("what the record must say", () => {
  it('is invalid when it names nobody who vouches', async () => {
    const { vouchedBy: _vouchedBy, ...unnamed } = record();
    for (const payload of [unnamed, record({ vouchedBy: '' }), record({ vouchedBy: null }), record({ vouchedBy: ['Olive Owner'] })]) {
      expect(await reasonOf(embedded(jws(payload)))).toEqual(['invalid', 'attestation_mismatch', ['invalid:attestation_mismatch']]);
    }
  });

  it('is invalid when the entry names another sender than the record, and takes the sender from the record alone', async () => {
    const mismatch = ['invalid', 'attestation_mismatch', ['invalid:attestation_mismatch']];
    expect(await reasonOf(embedded(jws(record()), { identifiedBy: 'BKey' }))).toEqual(mismatch);
    expect(await reasonOf(embedded(jws(record()), { identityStatement: 'Identified by BKey' }))).toEqual(mismatch);
    expect(await reasonOf(embedded(jws(record()), { identifiedBy: null }))).toEqual(mismatch);
    expect(await reasonOf(embedded(jws(record({ vouchedBy: 'Someone Else' }))))).toEqual(mismatch);
    // An entry that repeats neither is read from the record.
    const bare = await check([embedded(jws(record()), { identifiedBy: undefined, identityStatement: undefined })]);
    expect(brief(bare)).toEqual(['valid', undefined, ['valid:-']]);
    expect(bare.signers[0]).toMatchObject({ identifiedBy: SENDER, identityStatement: STATEMENT });
    // A failed entry shows no sender's name at all.
    const failed = await check([embedded(jws(record()), { identifiedBy: 'BKey' })]);
    expect(failed.signers[0]).toMatchObject({ identifiedBy: null, identityStatement: 'Identified by the sender, not by BKey' });
  });

  it('is invalid when it is for another envelope, signer, document or address, or its signature does not verify', async () => {
    for (const payload of [
      record({ signingRequestBundleId: 'another' }),
      record({ signerId: 'another' }),
      record({ documentHash: 'c'.repeat(64) }),
      record({ signerEmailSha256: sha256('someone.else@example.test') }),
      record({ typedName: undefined }),
      record({ signedAt: undefined }),
    ]) {
      expect(await reasonOf(embedded(jws(payload)))).toEqual(['invalid', 'attestation_mismatch', ['invalid:attestation_mismatch']]);
    }
    const forger = serverKey('server-2026-12');
    const bad = ['invalid', 'bad_attestation', ['invalid:bad_attestation']];
    expect(await reasonOf(embedded(jws(record(), {}, forger.privateKey)))).toEqual(bad);
    const [head, , tail] = jws(record()).split('.') as [string, string, string];
    expect(await reasonOf(embedded(`${head}.${b64(record({ vouchedBy: 'Someone Else' }))}.${tail}`))).toEqual(bad);
    expect(await reasonOf(embedded(jws(record(), { alg: 'none' })))).toEqual(bad);
    expect(await reasonOf(embedded(null))).toEqual(bad);
  });

  it('never counts one record as two signers', async () => {
    const one = jws(record());
    const result = await check([embedded(one), embedded(one, { signerId: 'another-row' })]);
    expect([result.status, result.reason]).toEqual(['invalid', 'signer_duplicate']);
  });

  it('checks their answers against the hash in the record', async () => {
    const vectors = fixtureJson<{ cases: { name: string; input: FieldValuesInput; hash: string }[] }>(
      'doc-signing-field-values-hash-v2.json',
    );
    const { input, hash } = vectors.cases.find((c) => c.name === 'one_text')!;
    const answers = { signerId: input.signerId, fieldValuesHash: hash, fieldValuesSalt: input.salt, fields: input.fields };
    const signed = jws(record({ signerId: input.signerId, fieldValuesHash: hash }));
    const good = await check([embedded(signed, answers)]);
    expect(brief(good)).toEqual(['valid', undefined, ['valid:-']]);
    expect(good.signers[0]!.fields).toEqual([{ ...input.fields[0], truncated: false }]);
    const changed = { ...answers, fields: [{ ...input.fields[0]!, value: 'Acme Ltd' }] };
    expect((await check([embedded(signed, changed)])).reason).toBe('field_values_mismatch');
  });

  it("lets nothing in the sender's name act on the terminal", async () => {
    const name = 'Olive‮\nOwner\u001b[2J';
    const result = await check([embedded(jws(record({ vouchedBy: name })), { identifiedBy: name, identityStatement: `Identified by ${name}, not by BKey` })]);
    expect(result.signers[0]!.identifiedBy).toBe(name);
    const lines = formatResult(result);
    expect(lines).toContain('  1. Ben Typed (identified by Olive??Owner?[2J, not by BKey): valid');
    expect(lines.join('')).not.toMatch(/[‮\u001b\n]/);
  });
});
