// copyright © 2026 bkey inc. all rights reserved.
//
// No signed PDF is checked in anywhere to copy (the server's own test stamps
// one as it runs), so each test builds one: a real PDF, the proof attached to
// it with pdf-lib exactly as the server attaches it, and signatures made by
// node:crypto over the text a signer's phone signs.

import { runInNewContext } from 'node:vm';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ed25519Key, secp256k1Key } from '../test/keys.js';
import { ENVELOPE_ID, proofOf, resign, sha256, signerEntry, type Entry } from '../test/proofs.js';
import { blankPdf, fixtureJson, pdfWithProof } from '../test/support.js';
import type { FieldValuesInput } from './fields.js';
import type { DidDocument, VerifyResult } from './types.js';
import { formatResult } from './format.js';
import { verifyPdf, verifyProof } from './verify.js';

const original = await blankPdf();
const documentHash = sha256(original);
const brief = (r: VerifyResult) => [r.status, r.reason, r.signers.map((s) => `${s.status}:${s.reason ?? '-'}`)];

/** Check a proof as a holder of the signed PDF and the original would. */
async function check(signers: Record<string, unknown>[], overrides = {}, options = {}) {
  const pdf = await pdfWithProof(proofOf(documentHash, signers, overrides), { original });
  return verifyPdf(pdf, { original, ...options });
}

let fetched: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetched = vi.fn(() => Promise.reject(new Error('the verifier must not fetch')));
  vi.stubGlobal('fetch', fetched);
});
afterEach(() => {
  // Every test in this file, whatever it checked, made no request.
  expect(fetched).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});

describe('a signed PDF and its original', () => {
  for (const makeKey of [ed25519Key, secp256k1Key]) {
    it(`is valid when every check passes (${makeKey().type})`, async () => {
      const result = await check([signerEntry({ key: makeKey(), documentHash })]);
      expect(result).toMatchObject({
        status: 'valid',
        proof: { version: 2, envelopeId: ENVELOPE_ID, documentHash },
        document: { status: 'valid' },
        signers: [{ status: 'valid', keyBinding: 'self_certifying', assurance: 'device_key' }],
      });
      expect(result.reason).toBeUndefined();
      expect(result.checked.map((c) => c.code)).toEqual(['proof_read', 'signatures', 'key_belongs_to_did', 'original_hash']);
      expect(result.notChecked.map((c) => c.code)).toEqual(
        expect.arrayContaining(['pdf_seal', 'pdf_content', 'signer_identity', 'everyone_signed', 'signing_time', 'key_status']),
      );
    });
  }

  it('reads an entry with no assurance as a signer with a key (version 2 as first written)', async () => {
    const { assurance: _assurance, ...first } = signerEntry({ documentHash });
    const result = await check([first]);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-']]);
    expect(result.signers[0]).toMatchObject({ assurance: null, keyBinding: 'self_certifying' });
  });

  it('is valid with two signers, and names each', async () => {
    const a = signerEntry({ documentHash, signerId: 'signer-a' });
    const b = signerEntry({ documentHash, signerId: 'signer-b', key: secp256k1Key() });
    const result = await check([a, b]);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
    expect(result.signers.map((s) => [s.index, s.signerId, s.signerDid])).toEqual([
      [0, 'signer-a', a.signerDid],
      [1, 'signer-b', b.signerDid],
    ]);
  });

  it('is never valid without the original: the signatures check, the content is not tied to them', async () => {
    const pdf = await pdfWithProof(proofOf(documentHash, [signerEntry({ documentHash })]), { original });
    const result = await verifyPdf(pdf);
    expect(brief(result)).toEqual(['unverifiable', 'original_not_supplied', ['valid:-']]);
    expect(result.document).toMatchObject({ status: 'unverifiable', reason: 'original_not_supplied' });
    expect(result.checked.map((c) => c.code)).not.toContain('original_hash');
  });

  it('is invalid for another document: a real proof attached to a different file', async () => {
    const other = await blankPdf(300, 300);
    const pdf = await pdfWithProof(proofOf(documentHash, [signerEntry({ documentHash })]), { original: other });
    const result = await verifyPdf(pdf, { original: other });
    expect(brief(result)).toEqual(['invalid', 'document_hash_mismatch', ['valid:-']]);
    // One changed byte in the original is another document too.
    const changed = original.slice();
    changed[changed.length - 20]! ^= 1;
    expect((await verifyPdf(pdf, { original: changed })).reason).toBe('document_hash_mismatch');
    expect((await verifyPdf(pdf, { original: 'not bytes' as unknown as Uint8Array })).reason).toBe('document_hash_mismatch');
  });
});

describe('a tampered proof', () => {
  const entry = () => signerEntry({ documentHash });
  const cases: [string, (e: Entry) => Record<string, unknown>, string][] = [
    ['the payload was edited', (e) => ({ ...e, payload: { ...e.payload, filename: 'other.pdf' } }), 'payload_mismatch'],
    ['the payload names another envelope', (e) => resign(e, ed25519Key(), (p) => { p.signingRequestBundleId = 'another'; }), 'payload_mismatch'],
    ['the signed text was edited', (e) => ({ ...e, signedMessage: e.signedMessage.replace('Lease', 'Loan') }), 'bad_signature'],
    ['the signature was edited', (e) => ({ ...e, signatureValue: `${e.signatureValue[0] === 'A' ? 'B' : 'A'}${e.signatureValue.slice(1)}` }), 'bad_signature'],
    ['the signature is not base64', (e) => ({ ...e, signatureValue: '***' }), 'bad_signature'],
    ['the key was swapped for another', (e) => ({ ...e, publicKeyMultibase: ed25519Key().publicKeyMultibase }), 'bad_signature'],
    ['the signature is missing', (e) => ({ ...e, signatureValue: undefined }), 'no_signature'],
    ['the DID was swapped for another', (e) => ({ ...e, signerDid: 'did:bkey:zSomeoneElse' }), 'request_mismatch'],
    ['the key id belongs to another DID', (e) => ({ ...e, verificationMethod: 'did:bkey:zSomeoneElse#key-0' }), 'request_mismatch'],
    ['a field appears that nobody signed', (e) => ({ ...e, fields: [{ id: 'x', type: 'text', label: null, value: 'added' }] }), 'field_values_mismatch'],
  ];
  for (const [name, change, reason] of cases) {
    it(`is not valid when ${name}`, async () => {
      const result = await check([change(entry())]);
      expect(result.status).not.toBe('valid');
      expect(result.reason).toBe(reason);
    });
  }

  it('is invalid when the proof names another document hash than the signers signed', async () => {
    const result = await check([entry()], { documentHash: 'a'.repeat(64) });
    expect(result.status).toBe('invalid');
    expect(result.signers[0]!.reason).toBe('payload_mismatch');
  });

  it('is invalid when the signed text is some other kind of request', async () => {
    const result = await check([signerEntry({ documentHash, transactionType: 'login' })]);
    expect(brief(result)).toEqual(['invalid', 'request_mismatch', ['invalid:request_mismatch']]);
  });

  it('is invalid when two signers swap signatures, or one entry is listed twice', async () => {
    const a = signerEntry({ documentHash, signerId: 'signer-a' });
    const b = signerEntry({ documentHash, signerId: 'signer-b' });
    const swapped = await check([{ ...a, signatureValue: b.signatureValue }, { ...b, signatureValue: a.signatureValue }]);
    expect(brief(swapped)).toEqual(['invalid', 'bad_signature', ['invalid:bad_signature', 'invalid:bad_signature']]);
    // One good signer does not carry a bad one.
    const mixed = await check([a, { ...b, signatureValue: ed25519Key().sign(b.signedMessage) }]);
    expect(brief(mixed)).toEqual(['invalid', 'bad_signature', ['valid:-', 'invalid:bad_signature']]);
    expect((await check([a, a])).reason).toBe('signer_duplicate');
  });

  it('never counts one signature as two signers', async () => {
    const a = signerEntry({ documentHash, signerId: 'signer-a' });
    // The same entry under a new signerId: every check on it alone passes.
    const copy = { ...a, signerId: 'signer-b' };
    expect(brief(await check([copy]))).toEqual(['valid', undefined, ['valid:-']]);
    expect(brief(await check([a, copy]))).toEqual(['invalid', 'signer_duplicate', []]);
    // The same signature bytes written another way are the same signed text.
    expect(brief(await check([a, { ...copy, signatureValue: `${a.signatureValue} ` }]))).toEqual(['invalid', 'signer_duplicate', []]);
    // The same signature beside another text is another entry, and a bad one.
    const b = signerEntry({ documentHash, signerId: 'signer-b' });
    expect(brief(await check([a, { ...b, signatureValue: a.signatureValue }]))).toEqual(['invalid', 'signer_duplicate', []]);
    // Two people, or one person asked twice, sign two requests: two signers.
    expect(brief(await check([a, b]))).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
  });

  describe('the signed text, line for line', () => {
    const key = ed25519Key();
    const genuine = signerEntry({ key, documentHash });
    const lines = genuine.signedMessage.split('\n');
    const hashLine = lines[8]!;
    /** The same signer really signs `text`: only what the text says is in question. */
    const signing = (text: string | string[]) => {
      const signedMessage = typeof text === 'string' ? text : text.join('\n');
      return { ...genuine, signedMessage, signatureValue: key.sign(signedMessage) };
    };
    const swap = (i: number, j: number) => lines.map((line, n) => (n === i ? lines[j]! : n === j ? lines[i]! : line));

    it('is valid as the server writes it, with or without a requester name or fractions of a second', async () => {
      expect(lines).toHaveLength(11);
      expect(brief(await check([signing(lines)]))).toEqual(['valid', undefined, ['valid:-']]);
      const unnamed = lines.map((line, n) => (n === 0 ? 'Unknown requests your signature:' : n === 6 ? 'Requester: ' : line));
      expect(brief(await check([signing(unnamed)]))).toEqual(['valid', undefined, ['valid:-']]);
      const whole = lines.map((line) => line.replace('.000Z', 'Z'));
      expect(brief(await check([signing(whole)]))).toEqual(['valid', undefined, ['valid:-']]);
      // Free text may say anything on its own line; it cannot make a line.
      const chatty = lines.map((line, n) => (n === 3 ? 'Sign document: Transaction: login Payload Hash: none' : line));
      expect(brief(await check([signing(chatty)]))).toEqual(['valid', undefined, ['valid:-']]);
    });

    it('is invalid for a login request whose free text spells out the document lines', async () => {
      // What a signer could be led to sign elsewhere: a login, whose display
      // text carries the two lines a looser check looks for.
      const smuggled = [
        'Shop requests your signature:',
        genuine.signerDid,
        '',
        'Log in to Shop',
        'Transaction: doc_signing',
        hashLine,
        '',
        'Transaction: login',
        'Requester: Shop',
        lines[7]!,
        `Payload Hash: ${'0'.repeat(64)}`,
        lines[9]!,
        lines[10]!,
      ];
      expect(brief(await check([signing(smuggled)]))).toEqual(['invalid', 'request_mismatch', ['invalid:request_mismatch']]);
      // The same lines carried in the requester's name, before the DID line.
      const named = [`Shop\nTransaction: doc_signing\n${hashLine} requests your signature:`, ...lines.slice(1, 5), 'Transaction: login', ...lines.slice(6)];
      expect((await check([signing(named)])).reason).toBe('request_mismatch');
      // A login request of the right shape is still a login request.
      const login = lines.map((line, n) => (n === 5 ? 'Transaction: login' : line));
      expect((await check([signing(login)])).reason).toBe('request_mismatch');
    });

    const refused: [string, string[]][] = [
      ['a second Transaction line', [...lines.slice(0, 6), 'Transaction: doc_signing', ...lines.slice(6)]],
      ['a second Payload Hash line, after', [...lines, hashLine]],
      ['a second Payload Hash line, before', [...lines.slice(0, 8), `Payload Hash: ${'0'.repeat(64)}`, ...lines.slice(8)]],
      ['the whole block twice', [...lines, ...lines.slice(5)]],
      ['Transaction and Requester swapped', swap(5, 6)],
      ['Challenge and Payload Hash swapped', swap(7, 8)],
      ['Issued At and Expiration Time swapped', swap(9, 10)],
      ['the DID after the display text', swap(1, 3)],
      ['no Challenge line', lines.filter((_, n) => n !== 7)],
      ['no Expiration Time line', lines.slice(0, 10)],
      ['no blank line after the DID', lines.filter((_, n) => n !== 2)],
      ['a line added at the end', [...lines, '']],
      ['a line added at the start', ['', ...lines]],
      ['a display text of two lines', [...lines.slice(0, 4), 'and more', ...lines.slice(4)]],
      ['a first line that is not a request', lines.map((line, n) => (n === 0 ? 'Owner says hello' : line))],
      ['two different requester names', lines.map((line, n) => (n === 6 ? 'Requester: Somebody else' : line))],
      ['a challenge that is not 32 bytes of hex', lines.map((line, n) => (n === 7 ? 'Challenge: abc' : line))],
      ['a payload hash in capitals', lines.map((line, n) => (n === 8 ? line.toUpperCase().replace('PAYLOAD HASH', 'Payload Hash') : line))],
      ['a time that is not a time', lines.map((line, n) => (n === 9 ? 'Issued At: yesterday' : line))],
      ['a label without its space', lines.map((line, n) => (n === 5 ? 'Transaction:doc_signing' : line))],
      ['Windows line ends', lines.map((line, n) => (n < 10 ? `${line}\r` : line))],
    ];
    for (const [name, text] of refused) {
      it(`is invalid with ${name}`, async () => {
        // The signature itself is good: the signer's key over exactly this text.
        expect(brief(await check([signing(text)]))).toEqual(['invalid', 'request_mismatch', ['invalid:request_mismatch']]);
      });
    }

    it('is invalid without an Issued At or an Expiration Time', async () => {
      for (const n of [9, 10]) {
        const empty = lines.map((line, i) => (i === n ? line.slice(0, line.indexOf(':') + 2) : line));
        expect(brief(await check([signing(empty)])), String(n)).toEqual(['invalid', 'request_mismatch', ['invalid:request_mismatch']]);
      }
    });

    it('is invalid when the text holds half a surrogate pair, alone or beside the real entry', async () => {
      // U+FFFD is legal free text. Half a surrogate pair encodes to the same
      // bytes, so the same signature verifies over a string that differs.
      const real = signing(lines.map((line, n) => (n === 3 ? 'Sign document: Lease \ufffd' : line)));
      expect(brief(await check([real]))).toEqual(['valid', undefined, ['valid:-']]);
      for (const half of ['\ud800', '\udfff']) {
        const twin = { ...real, signerId: 'signer-b', signedMessage: real.signedMessage.replace('\ufffd', half) };
        expect(new TextEncoder().encode(twin.signedMessage)).toEqual(new TextEncoder().encode(real.signedMessage));
        expect(brief(await check([twin]))).toEqual(['invalid', 'request_mismatch', ['invalid:request_mismatch']]);
        expect(brief(await check([real, twin]))).toEqual(['invalid', 'signer_duplicate', []]);
        expect(brief(await check([twin, real]))).toEqual(['invalid', 'signer_duplicate', []]);
      }
    });

    it('is invalid when the signature is spelled any way but the server\'s, alone or beside the real entry', async () => {
      const spelled = (value: string) => ({ ...genuine, signerId: 'signer-b', signatureValue: value });
      const raw = Buffer.from(genuine.signatureValue, 'base64');
      expect(genuine.signatureValue).toBe(raw.toString('base64'));
      const variants = [
        genuine.signatureValue.replace(/=+$/, ''),
        raw.toString('base64url'),
        `${genuine.signatureValue.slice(0, 4)}-${genuine.signatureValue.slice(4)}`,
        `${genuine.signatureValue}\n`,
        ` ${genuine.signatureValue}`,
        genuine.signatureValue.replace(/=+$/, '*=='),
        `${genuine.signatureValue}AAAA`,
        // The same bytes with other unused trailing bits.
        genuine.signatureValue.replace(/.==$/, (m) => `${m[0] === 'A' ? 'B' : String.fromCharCode(m.charCodeAt(0) + 1)}==`),
      ];
      // (Without "+" or "/" in it, the URL-safe spelling is the unpadded one.)
      for (const value of new Set(variants)) {
        expect(value).not.toBe(genuine.signatureValue);
        expect(brief(await check([spelled(value)])), JSON.stringify(value)).toEqual(['invalid', 'bad_signature', ['invalid:bad_signature']]);
        expect((await check([genuine, spelled(value)])).status, JSON.stringify(value)).toBe('invalid');
        expect((await check([spelled(value), genuine])).status, JSON.stringify(value)).toBe('invalid');
      }
      // Re-spelled signature and re-spelled text together: still one signing.
      const both = { ...spelled(variants[0]!), signedMessage: genuine.signedMessage };
      expect(brief(await check([genuine, both]))).toEqual(['invalid', 'signer_duplicate', []]);
    });

    it('is invalid when the one Payload Hash line names another request', async () => {
      const other = lines.map((line, n) => (n === 8 ? `Payload Hash: ${'0'.repeat(64)}` : line));
      expect(brief(await check([signing(other)]))).toEqual(['invalid', 'payload_mismatch', ['invalid:payload_mismatch']]);
    });
  });

  it("is invalid when a signer's entry comes from another envelope", async () => {
    const elsewhere = signerEntry({ documentHash, envelopeId: '44444444-4444-4444-8444-444444444444' });
    expect(brief(await check([elsewhere]))).toEqual(['invalid', 'payload_mismatch', ['invalid:payload_mismatch']]);
  });
});

describe("whose key it is", () => {
  const victim = ed25519Key();
  const victimDid = `did:bkey:${victim.publicKeyMultibase}`;
  const documentFor = (did: string, key: string, extra: Partial<DidDocument> = {}): DidDocument => ({
    id: did,
    verificationMethod: [{ id: `${did}#key-0`, publicKeyMultibase: key }],
    assertionMethod: [`${did}#key-0`],
    ...extra,
  });

  it('a forger who signs with their own key under a victim DID is never valid', async () => {
    const forger = ed25519Key();
    const forged = signerEntry({ key: forger, did: victimDid, documentHash });
    // The signature itself is good: it is the forger's.
    expect(brief(await check([forged]))).toEqual(['unverifiable', 'did_resolution_required', ['unverifiable:did_resolution_required']]);
    const resolveDid = vi.fn(async () => documentFor(victimDid, victim.publicKeyMultibase));
    expect(brief(await check([forged], {}, { resolveDid }))).toEqual(['unverifiable', 'key_not_listed', ['unverifiable:key_not_listed']]);
    expect(resolveDid).toHaveBeenCalledWith(victimDid);
  });

  it('a signer who has replaced their key is valid only through a resolver that lists the new key', async () => {
    const current = ed25519Key();
    const rotated = signerEntry({ key: current, did: victimDid, documentHash });
    const listed = documentFor(victimDid, current.publicKeyMultibase);
    const result = await check([rotated], {}, { resolveDid: async () => listed });
    expect(result).toMatchObject({ status: 'valid', signers: [{ status: 'valid', keyBinding: 'resolved' }] });
    expect(result.notChecked.map((c) => c.code)).not.toContain('key_status');

    const answers: [unknown, string][] = [
      [null, 'did_not_found'],
      [documentFor('did:bkey:zOther', current.publicKeyMultibase), 'did_resolution_failed'],
      ['<html>', 'did_resolution_failed'],
      [{ ...listed, assertionMethod: [] }, 'key_not_listed'],
      [{ ...listed, verificationMethod: [{ ...listed.verificationMethod![0]!, revokedAt: '2027-01-01T00:00:00Z' }] }, 'key_not_listed'],
      [{ id: victimDid }, 'key_not_listed'],
    ];
    for (const [answer, reason] of answers) {
      const resolveDid = async () => answer as DidDocument | null;
      expect(brief(await check([rotated], {}, { resolveDid }))).toEqual(['unverifiable', reason, [`unverifiable:${reason}`]]);
    }
    const failing = async () => {
      throw new Error('offline');
    };
    const down = await check([rotated], {}, { resolveDid: failing });
    expect(brief(down)).toEqual(['unverifiable', 'did_resolution_failed', ['unverifiable:did_resolution_failed']]);
    expect(down.detail).toContain('offline');
  });

  it('does not call the resolver for a DID named after its key, or for a signature that fails', async () => {
    const resolveDid = vi.fn(async () => null);
    const good = signerEntry({ documentHash, signerId: 'good' });
    const bad = { ...signerEntry({ key: ed25519Key(), did: victimDid, documentHash, signerId: 'bad' }), signatureValue: ed25519Key().sign('something else') };
    expect(brief(await check([good, bad], {}, { resolveDid }))).toEqual(['invalid', 'bad_signature', ['valid:-', 'invalid:bad_signature']]);
    expect(resolveDid).not.toHaveBeenCalled();
  });

  it('reads a did:key the same way, and cannot check a proof that holds no key', async () => {
    const key = ed25519Key();
    const result = await check([signerEntry({ key, did: `did:key:${key.publicKeyMultibase}`, documentHash })]);
    expect(result.signers[0]).toMatchObject({ status: 'valid', keyBinding: 'self_certifying' });
    const noKey = await check([{ ...signerEntry({ documentHash }), publicKeyMultibase: null }]);
    expect(brief(noKey)).toEqual(['unverifiable', 'key_not_in_proof', ['unverifiable:key_not_in_proof']]);
  });

  it('cannot check a signer who signed from an email link, or in a way it does not know', async () => {
    const guest = { assurance: 'email_link', signerId: 'guest', signerDid: null, typedName: 'Ben', attestationJws: 'a.b.c' };
    const result = await check([signerEntry({ documentHash }), guest]);
    expect(brief(result)).toEqual(['unverifiable', 'server_key_required', ['valid:-', 'unverifiable:server_key_required']]);
    const odd = await check([{ ...signerEntry({ documentHash }), assurance: 'notary' }]);
    expect(brief(odd)).toEqual(['unverifiable', 'assurance_unknown', ['unverifiable:assurance_unknown']]);
  });
});

describe('field values (proof version 3)', () => {
  const vectors = fixtureJson<{ cases: { name: string; input: FieldValuesInput; hash: string }[] }>(
    'doc-signing-field-values-hash-v2.json',
  );
  const vector = (name: string) => vectors.cases.find((c) => c.name === name)!;
  const filled = (name: string, change: (fields: FieldValuesInput['fields']) => void = () => {}) => {
    const { input, hash } = vector(name);
    const fields = structuredClone(input.fields);
    change(fields);
    return signerEntry({ documentHash, signerId: input.signerId, salt: input.salt, fieldValuesHash: hash, fields });
  };

  it('is valid, and gives the answers in reading order, for the shared vectors', async () => {
    for (const name of ['one_text', 'sorted_by_id', 'checkbox_false_and_blank', 'latin1_text', 'json_escapes']) {
      const entry = filled(name);
      const result = await check([entry]);
      expect(brief(result), name).toEqual(['valid', undefined, ['valid:-']]);
      expect(result.proof!.version).toBe(3);
      expect(result.checked.map((c) => c.code)).toContain('field_values');
      expect(result.signers[0]!.fields.map(({ id, type, label, value }) => ({ id, type, label, value }))).toEqual(
        [...vector(name).input.fields].sort((a, b) => (a.id < b.id ? -1 : 1)),
      );
    }
  });

  it('orders answers by page, then down the page, then across', async () => {
    const { input, hash } = vector('sorted_by_id');
    const at = [{ page: 2, y: 0.1 }, { page: 1, y: 0.5 }, { page: 1, y: 0.2, x: 0.6 }, { page: 1, y: 0.2, x: 0.1 }];
    const fields = input.fields.map((f, i) => ({ ...f, ...at[i] }));
    const entry = signerEntry({ documentHash, signerId: input.signerId, salt: input.salt, fieldValuesHash: hash, fields });
    const result = await check([entry]);
    expect(result.signers[0]!.fields.map((f) => f.label)).toEqual(['Full name', 'Email', 'Title', 'Agree']);
    // The positions in the entry are not signed: moving them moves nothing.
    const moved = { ...entry, fields: (entry.fields as Record<string, unknown>[]).map((f, i) => ({ ...f, page: 9 - i, y: 0, x: 0 })) };
    const again = await check([moved]);
    expect(brief(again)).toEqual(['valid', undefined, ['valid:-']]);
    expect(again.signers[0]!.fields.map((f) => f.label)).toEqual(['Full name', 'Email', 'Title', 'Agree']);
  });

  const tampered: [string, (e: Entry) => Record<string, unknown>][] = [
    ['a value was changed', (e) => ({ ...e, fields: [{ ...(e.fields as object[])[0], value: 'Acme Ltd' }] })],
    ['a label was changed', (e) => ({ ...e, fields: [{ ...(e.fields as object[])[0], label: 'Employer' }] })],
    ['the salt was changed', (e) => ({ ...e, fieldValuesSalt: 'x'.repeat(43) })],
    ['the salt is missing', (e) => ({ ...e, fieldValuesSalt: undefined })],
    ['the hash shown was changed', (e) => ({ ...e, fieldValuesHash: 'b'.repeat(64) })],
    ['the fields were removed', (e) => ({ ...e, fields: [] })],
    ['a field was added', (e) => ({ ...e, fields: [...(e.fields as object[]), { id: 'z', type: 'text', label: null, value: 'more' }] })],
    ['a field is listed twice', (e) => ({ ...e, fields: [...(e.fields as object[]), ...(e.fields as object[])] })],
    ['the answers moved to another signer', (e) => ({ ...e, signerId: 'ffffffff-0000-4000-8000-000000000009' })],
  ];
  for (const [name, change] of tampered) {
    it(`is invalid when ${name}`, async () => {
      const result = await check([change(filled('one_text'))]);
      expect(brief(result)).toEqual(['invalid', 'field_values_mismatch', ['invalid:field_values_mismatch']]);
      expect(result.signers[0]!.fields).toEqual([]);
    });
  }

  it('is invalid when a required field was signed blank', async () => {
    const { input, hash } = vector('optional_left_blank');
    const fields = input.fields.map((f) => ({ ...f, required: true }));
    const entry = signerEntry({ documentHash, signerId: input.signerId, salt: input.salt, fieldValuesHash: hash, fields });
    expect((await check([entry])).reason).toBe('field_values_mismatch');
  });

  it('is invalid when a checkbox holds text, even if the signer signed exactly that', async () => {
    // The server's check accepts this; the bkey.id page refuses it. The stricter one is kept.
    const { input } = vector('checkbox_true');
    const fields = input.fields.map((f) => ({ ...f, value: 'yes' }));
    const { fieldValuesHash } = await import('./fields.js');
    const hash = fieldValuesHash({ ...input, fields });
    const entry = signerEntry({ documentHash, signerId: input.signerId, salt: input.salt, fieldValuesHash: hash, fields });
    expect((await check([entry])).reason).toBe('field_values_mismatch');
  });

  it('does not pass a version it cannot vouch for', async () => {
    const plain = signerEntry({ documentHash });
    expect(brief(await check([filled('one_text')], { version: 2 }))).toEqual(['unverifiable', 'proof_fields_unexpected', []]);
    expect(brief(await check([plain], { version: 3 }))).toEqual(['invalid', 'proof_fields_missing', []]);
    const unknownType = filled('one_text', (fields) => { fields[0]!.type = 'dropdown'; });
    expect(brief(await check([unknownType]))).toEqual(['unverifiable', 'field_type_unknown', []]);
  });
});

describe('proofs and files this package cannot or must not pass', () => {
  it('says an unknown proof version is unverifiable, never valid', async () => {
    for (const version of [1, 4, '2', undefined, null]) {
      const result = await check([signerEntry({ documentHash })], { version });
      expect(brief(result), String(version)).toEqual(['unverifiable', 'proof_version_unsupported', []]);
      expect(result.proof).toBeNull();
    }
  });

  it('says what is wrong with a proof that is not one', async () => {
    const entry = signerEntry({ documentHash });
    expect((await check([entry], { type: 'SomethingElse' })).reason).toBe('proof_malformed');
    expect((await check([])).reason).toBe('proof_malformed');
    expect((await check([entry], { signers: 'none' })).reason).toBe('proof_malformed');
    expect((await check([entry], { documentHash: 'ABC' })).reason).toBe('proof_malformed');
    expect((await check([{ ...entry, signerId: 7 }])).reason).toBe('proof_malformed');
    expect((await check(Array.from({ length: 1001 }, (_, i) => ({ signerId: `s${i}` })))).reason).toBe('proof_limits_exceeded');
  });

  it('reports a cut-short, oversized, empty or proofless file without throwing', async () => {
    const pdf = await pdfWithProof(proofOf(documentHash, [signerEntry({ documentHash })]), { original });
    const outcome = async (bytes: Uint8Array, options = {}) => brief(await verifyPdf(bytes, { original, ...options }));
    expect(await outcome(pdf.subarray(0, pdf.length - 200))).toEqual(['invalid', 'pdf_malformed', []]);
    expect(await outcome(pdf, { maxPdfBytes: 1000 })).toEqual(['unverifiable', 'pdf_too_large', []]);
    expect(await outcome(new Uint8Array(0))).toEqual(['invalid', 'not_a_pdf', []]);
    expect(await outcome(original)).toEqual(['invalid', 'proof_missing', []]);
    const nothing = await verifyPdf(original);
    expect(nothing.notChecked.map((c) => c.code)).toEqual(['everything']);
  });

  it('never throws, whatever is handed to verifyProof', async () => {
    const entry = signerEntry({ documentHash });
    const hostile: unknown[] = [
      null, undefined, 0, 'proof', [], [[]], {}, { type: 'BKeySignProof' },
      proofOf(documentHash, [null as unknown as Record<string, unknown>]),
      proofOf(documentHash, [{ ...entry, payload: null }]),
      proofOf(documentHash, [{ ...entry, payload: { n: 2 ** 60 } }]),
      proofOf(documentHash, [{ ...entry, signedMessage: '' }]),
      proofOf(documentHash, [{ ...entry, publicKeyMultibase: 'z' }]),
      proofOf(documentHash, [{ ...entry, fields: [null, 1, 'x', { type: 'text' }] }], { version: 3 }),
      proofOf(documentHash, [{ ...entry, fields: { length: 3 } }], { version: 3 }),
    ];
    for (const [i, proof] of hostile.entries()) {
      const result = await verifyProof(proof, { original });
      expect(result.status, `input ${i}`).not.toBe('valid');
      expect(result.reason).toBeTypeOf('string');
    }
  });
});

describe('what the caller hands in', () => {
  it('takes bytes made in another realm, for the PDF and for the original', async () => {
    const elsewhere = (bytes: Uint8Array): Uint8Array => {
      const copy = runInNewContext(`new Uint8Array(${bytes.length})`) as Uint8Array;
      copy.set(bytes);
      return copy;
    };
    const pdf = await pdfWithProof(proofOf(documentHash, [signerEntry({ documentHash })]), { original });
    expect(elsewhere(pdf) instanceof Uint8Array).toBe(false);
    const result = await verifyPdf(elsewhere(pdf), { original: elsewhere(original) });
    expect([result.status, result.reason]).toEqual(['valid', undefined]);
    const buffers = await verifyPdf(elsewhere(pdf).buffer as ArrayBuffer, { original: elsewhere(original).buffer as ArrayBuffer });
    expect(buffers.status).toBe('valid');
    expect((await verifyPdf(pdf, { original: new DataView(original.buffer, original.byteOffset, original.byteLength) as unknown as Uint8Array })).status).toBe('valid');
    expect((await verifyPdf(pdf, { original: [...original] as unknown as Uint8Array })).reason).toBe('document_hash_mismatch');
  });

  it('reports its own failure as unverifiable, never as a finding about the proof', async () => {
    const pdf = await pdfWithProof(proofOf(documentHash, [signerEntry({ documentHash })]), { original });
    const options = {
      get original(): Uint8Array {
        throw new Error('boom');
      },
    };
    const result = await verifyPdf(pdf, options);
    expect([result.status, result.reason]).toEqual(['unverifiable', 'internal_error']);
  });
});

// What anyone can do with no key but their own: change the document, make a
// key, name a DID after it and write a whole proof under that DID.
describe('a proof written by a stranger under a DID they just made', () => {
  const anna = signerEntry({ documentHash });
  const changed = new TextEncoder().encode('%PDF-1.7 the lease, with another rent');
  const forgedHash = sha256(changed);
  const forger = signerEntry({ documentHash: forgedHash });
  const forge = async (options = {}) =>
    verifyPdf(await pdfWithProof(proofOf(forgedHash, [forger]), { original }), { original: changed, ...options });

  it('is valid for its key, and the answer says that is all it is', async () => {
    const result = await forge();
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-']]);
    expect(result.signers[0]).toMatchObject({ signerDid: forger.signerDid, keyBinding: 'self_certifying', typedName: null });
    expect(result.expectedSigners).toBeUndefined();
    expect(result.notChecked.map((c) => c.code)).toEqual(expect.arrayContaining(['issued_by_bkey', 'signer_identity']));
    const lines = formatResult(result, 'lease.pdf');
    expect(lines.slice(0, 2)).toEqual([
      'lease.pdf: VALID for these keys',
      '  Not confirmed: that BKey issued this file, or who holds each key. Compare each DID with one the signer gave you, or pass --signer.',
    ]);
    // Shown by its DID alone: the name in the signed request ("Anna") is the forger's to write.
    expect(lines).toContain(`  1. ${forger.signerDid}: valid`);
    expect(lines.join('\n')).not.toMatch(/Anna|Their own key/);
    expect(lines.join('\n')).toMatch(/Not checked:[^]*That BKey issued this file\./);
  });

  it('is not valid when the reader names the DID the real signer gave them', async () => {
    const result = await forge({ expectedSigners: [anna.signerDid] });
    expect(brief(result)).toEqual(['invalid', 'expected_signer_missing', ['unverifiable:signer_not_expected']]);
    expect(result.detail).toContain(anna.signerDid);
    expect(formatResult(result, 'lease.pdf')[0]).toBe('lease.pdf: INVALID (expected_signer_missing)');
    expect(formatResult(result).join('\n')).not.toMatch(/VALID for|signed by the DIDs you named/);
  });

  it('is valid when every signer is one named, and says so', async () => {
    const ben = signerEntry({ documentHash, signerId: 'aaaaaaaa-0000-4000-8000-000000000002' });
    const result = await check([anna, ben], {}, { expectedSigners: [ben.signerDid, anna.signerDid, anna.signerDid] });
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
    expect(result.expectedSigners).toEqual([ben.signerDid, anna.signerDid]);
    expect(result.checked.map((c) => c.code)).toContain('expected_signers');
    expect(result.notChecked.map((c) => c.code)).toContain('issued_by_bkey');
    expect(formatResult(result, 'lease.pdf')[0]).toBe('lease.pdf: VALID, signed by the DIDs you named');
  });

  it('is not valid when someone named did not sign, or someone not named did', async () => {
    const ben = signerEntry({ documentHash, signerId: 'aaaaaaaa-0000-4000-8000-000000000002' });
    const missing = await check([anna], {}, { expectedSigners: [anna.signerDid, ben.signerDid] });
    expect(brief(missing)).toEqual(['invalid', 'expected_signer_missing', ['valid:-']]);
    const extra = await check([anna, ben], {}, { expectedSigners: [anna.signerDid] });
    expect(brief(extra)).toEqual(['unverifiable', 'signer_not_expected', ['valid:-', 'unverifiable:signer_not_expected']]);
    // The DID an entry names is not signed until its signature checks: a junk
    // entry under the expected DID does not make "missing" into "cannot tell".
    const junk = { ...ben, signedMessage: ben.signedMessage.replace('Lease', 'Loan') };
    const { publicKeyMultibase: _key, ...keyless } = ben;
    for (const [entry, reason] of [[junk, 'bad_signature'], [keyless, 'key_not_in_proof']] as const) {
      const result = await check([anna, entry], {}, { expectedSigners: [anna.signerDid, ben.signerDid] });
      expect(result, reason).toMatchObject({ status: 'invalid', reason: reason === 'bad_signature' ? 'bad_signature' : 'expected_signer_missing' });
      expect(result.signers[1]!.reason).toBe(reason);
    }
    const junkOnly = await verifyProof(proofOf(documentHash, [keyless]), { original, expectedSigners: [ben.signerDid] });
    expect(brief(junkOnly)).toEqual(['invalid', 'expected_signer_missing', ['unverifiable:key_not_in_proof']]);
    // A key signed under the expected DID, which is named after another key
    // (a replaced key): nobody can tell from the file. Not a pass, not a finding.
    const rotated = signerEntry({ documentHash, did: ben.signerDid });
    const cannotTell = await check([rotated], {}, { expectedSigners: [ben.signerDid] });
    expect(brief(cannotTell)).toEqual(['unverifiable', 'did_resolution_required', ['unverifiable:did_resolution_required']]);
    expect(await verifyProof({ type: 'nope' }, { expectedSigners: [ben.signerDid, ben.signerDid] })).toMatchObject({ reason: 'proof_malformed', expectedSigners: [ben.signerDid] });
    expect((await verifyPdf(original, { expectedSigners: [ben.signerDid] })).expectedSigners).toEqual([ben.signerDid]);
    expect('expectedSigners' in (await verifyPdf(original))).toBe(false);
    // An empty list expects nobody; it is not the same as no list.
    expect(brief(await check([anna], {}, { expectedSigners: [] }))).toEqual(['unverifiable', 'signer_not_expected', ['unverifiable:signer_not_expected']]);
    // Compared letter for letter, and a failed check keeps its own reason.
    expect((await check([anna], {}, { expectedSigners: [anna.signerDid.toUpperCase()] })).status).toBe('invalid');
    const bad = await check([{ ...anna, signedMessage: anna.signedMessage.replace('Lease', 'Loan') }], {}, { expectedSigners: [anna.signerDid] });
    expect(brief(bad)).toEqual(['invalid', 'bad_signature', ['invalid:bad_signature']]);
  });
});
