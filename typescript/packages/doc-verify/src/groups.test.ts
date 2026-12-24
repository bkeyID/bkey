// copyright © 2026 bkey inc. all rights reserved.
//
// Signer groups: "any M of these N must sign". The people, the `groups`
// member and the summary lines are the BKey server's own test values
// (test/fixtures/doc-signing-quorum-proof-groups.json; SOURCE.json says where
// from). The server's tests use placeholder signatures, so the requests here
// are signed for real, each member's request carrying the `quorum` the server
// puts in it.

import { createSign, generateKeyPairSync } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ed25519Key } from '../test/keys.js';
import { ENVELOPE_ID, proofOf, resign, sha256, signerEntry, type Entry } from '../test/proofs.js';
import { blankPdf, fixtureJson, pdfWithProof } from '../test/support.js';
import type { ServerKey } from './attestation.js';
import { main, type CliIo } from './cli.js';
import { formatResult } from './format.js';
import { groupSummary } from './groups.js';
import type { VerifyOptions, VerifyResult } from './types.js';
import { verifyPdf, verifyProof } from './verify.js';

type Json = Record<string, unknown>;
interface Vectors {
  people: { id: string; name: string; status: string; groupId: string | null }[];
  quorum: Json;
  groups: (Json & { signed: string[]; notSigned: Json[] })[];
  summaries: { threshold: number; size: number; signed: string[]; summary: string }[];
}
const vectors = fixtureJson<Vectors>('doc-signing-quorum-proof-groups.json');

const original = await blankPdf();
const documentHash = sha256(original);

/** One signed entry per person, whoever the proof then lists. Members sign the group's rule. */
const entryOf = Object.fromEntries(
  vectors.people.map((person) => [
    person.id,
    signerEntry({ documentHash, signerId: person.id, ...(person.groupId ? { quorum: vectors.quorum } : {}) }),
  ]),
) as Record<string, Entry>;
const [ada, ben, cy, dee] = vectors.people.map((person) => entryOf[person.id]!) as [Entry, Entry, Entry, Entry];
/** The server's proof for the fixture: Ada and Ben signed for the Board, Cy was not needed, Dee is in no group. */
const signed = [ada, ben, dee];
const board = () => structuredClone(vectors.groups[0]!);

const brief = (r: VerifyResult) => [r.status, r.reason, r.signers.map((s) => `${s.status}:${s.reason ?? '-'}`)];
async function check(signers: Json[], groups: unknown, options: VerifyOptions = {}) {
  const proof = proofOf(documentHash, signers, groups === undefined ? {} : { groups });
  return verifyPdf(await pdfWithProof(proof, { original }), { original, ...options });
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

describe("the server's vector: 2 of 3 required, 2 signed, one not needed", () => {
  it('is valid, and reports the group from the signatures it counted', async () => {
    const result = await check(signed, vectors.groups);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
    expect(result.proof?.version).toBe(2);
    expect(result.groups).toEqual([
      {
        status: 'valid',
        groupId: 'group-1',
        name: 'Board',
        threshold: 2,
        size: 3,
        met: true,
        signed: ['signer-ada', 'signer-ben'],
        notCounted: [],
        notSigned: [{ signerId: 'signer-cy', name: 'Cy', outcome: 'not_needed' }],
        summary: `2 of 3 required; 2 signed (${ada.signerDid} and ${ben.signerDid})`,
      },
    ]);
    expect(result.signers.map((s) => s.groupId)).toEqual(['group-1', 'group-1', undefined]);
    expect(result.checked.map((c) => c.code)).toContain('groups');
    expect(result.notChecked.map((c) => c.code)).toEqual(expect.arrayContaining(['group_members', 'everyone_signed']));
  });

  it('never lists the member who was not needed among the signers, in the result or in the text', async () => {
    const result = await check(signed, vectors.groups);
    expect(result.signers.map((s) => s.signerId)).toEqual(['signer-ada', 'signer-ben', 'signer-dee']);
    const lines = formatResult(result, 'board.pdf');
    const signersAt = lines.indexOf('Signers:');
    const groupsAt = lines.indexOf('Signer groups:');
    expect(signersAt).toBeGreaterThan(0);
    expect(groupsAt).toBeGreaterThan(signersAt);
    // As a word: a DID is random letters and may hold "Cy" inside it.
    expect(lines.slice(signersAt, groupsAt).join('\n')).not.toMatch(/\bCy\b|signer-cy/);
    expect(lines[groupsAt + 1]).toBe(`  Board: 2 of 3 required; 2 signed (${ada.signerDid} and ${ben.signerDid}): valid`);
    expect(lines[groupsAt + 2]).toBe('     Did not sign, as the proof says: Cy (not needed)');
    expect(lines).toContain('     One of the signer group Board: any 2 of its 3 members had to sign.');
  });

  it("writes the summary line in the public check's words", () => {
    for (const { threshold, size, signed: names, summary } of vectors.summaries) {
      expect(groupSummary(threshold, size, names)).toBe(summary);
    }
  });

  it('counts a signature beyond the threshold: 2 of 3 required; 3 signed', async () => {
    const result = await check([ada, ben, cy, dee], [{ ...board(), signed: ['signer-ada', 'signer-ben', 'signer-cy'], notSigned: [] }]);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: ['signer-ada', 'signer-ben', 'signer-cy'] });
    expect(result.groups![0]!.summary).toMatch(/^2 of 3 required; 3 signed \(/);
  });

  it('prints the group with --json and in text, and exits 0', async () => {
    const files: Record<string, Uint8Array> = {
      'board-signed.pdf': await pdfWithProof(proofOf(documentHash, signed, { groups: vectors.groups }), { original }),
      'board.pdf': original,
    };
    const run = async (argv: string[]) => {
      const out: string[] = [];
      const io: CliIo = { readFile: async (path) => files[path]!, out: (line) => out.push(line), err: (line) => out.push(line) };
      return { code: await main(argv, io), out };
    };
    const text = await run(['board-signed.pdf', '--original', 'board.pdf']);
    expect(text.code).toBe(0);
    expect(text.out.join('\n')).toContain('Signer groups:\n  Board: 2 of 3 required; 2 signed (');
    const json = await run(['board-signed.pdf', '--original', 'board.pdf', '--json']);
    expect(json.code).toBe(0);
    expect(JSON.parse(json.out[0]!).groups[0]).toMatchObject({ name: 'Board', threshold: 2, size: 3, met: true, status: 'valid' });
  });
});

describe('a document with no signer group', () => {
  it('verifies exactly as before: no member about groups anywhere in the result', async () => {
    const plain = signerEntry({ documentHash, signerId: 'signer-dee' });
    const result = await check([plain], undefined);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-']]);
    expect('groups' in result).toBe(false);
    expect('groupId' in result.signers[0]!).toBe(false);
    expect(result.checked.map((c) => c.code)).toEqual(['proof_read', 'signatures', 'key_belongs_to_did', 'original_hash']);
    expect(result.notChecked.map((c) => c.code).filter((code) => code.startsWith('group'))).toEqual([]);
    expect(formatResult(result).join('\n')).not.toMatch(/group/i);
  });
});

describe("the proof's own word is never what makes a group pass", () => {
  it('is invalid when fewer signatures than the threshold are there, whatever "met" says', async () => {
    const result = await check([ada, dee], [{ ...board(), met: true, signed: ['signer-ada'], notSigned: [{ signerId: 'signer-cy', name: 'Cy', outcome: 'not_needed' }] }]);
    expect(brief(result)).toEqual(['invalid', 'group_threshold_not_met', ['valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_threshold_not_met', met: false, signed: ['signer-ada'] });
    expect(result.groups![0]!.summary).toBe(`2 of 3 required; 1 signed (${ada.signerDid}); not reached`);
    expect(formatResult(result)[0]).toBe('This PDF: INVALID (group_threshold_not_met)');
  });

  it('does not count a member whose signature fails, and is invalid', async () => {
    const forged = { ...ben, signatureValue: ada.signatureValue.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) };
    const result = await check([ada, forged, dee], vectors.groups);
    expect(brief(result)).toEqual(['invalid', 'bad_signature', ['valid:-', 'invalid:bad_signature', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({
      status: 'invalid',
      reason: 'group_threshold_not_met',
      met: false,
      signed: ['signer-ada'],
      notCounted: ['signer-ben'],
    });
    expect(formatResult(result)).toContain(`     Listed as signed, not counted: ${ben.signerDid}`);
  });

  it('is invalid when any signature present fails, even with the threshold met by others', async () => {
    const forged = { ...cy, signedMessage: cy.signedMessage.replace('Lease', 'Loan') };
    const result = await check([ada, ben, forged, dee], [{ ...board(), signed: ['signer-ada', 'signer-ben', 'signer-cy'], notSigned: [] }]);
    expect(result.status).toBe('invalid');
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: ['signer-ada', 'signer-ben'], notCounted: ['signer-cy'] });
  });

  it('is unverifiable, not a pass, when the threshold is reached only with signatures that could not be checked', async () => {
    const guest = { assurance: 'email_link', signerId: 'signer-ben', signerDid: null, typedName: 'Ben', attestationJws: 'a.b.c' };
    const result = await check([ada, guest, dee], vectors.groups);
    expect(brief(result)).toEqual(['unverifiable', 'server_key_required', ['valid:-', 'unverifiable:server_key_required', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'unverifiable', reason: 'group_threshold_unconfirmed', met: false, notCounted: ['signer-ben'] });
  });

  it('refuses a proof that itself says a group fell short', async () => {
    const result = await check(signed, [{ ...board(), met: false }]);
    expect(result.status).toBe('invalid');
    expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_threshold_not_met', met: true });
  });
});

describe('a group whose account disagrees with what its members signed', () => {
  const restated = (change: Json) => check(signed, [{ ...board(), ...change }]);

  it('is invalid when the proof states another threshold, size, id or name than the members signed', async () => {
    for (const change of [{ threshold: 1 }, { size: 4 }, { threshold: 3 }, { groupId: 'group-2' }, { name: 'Bored' }]) {
      const result = await restated(change);
      expect([change, ...brief(result)]).toEqual([
        change,
        'invalid',
        'quorum_mismatch',
        ['invalid:quorum_mismatch', 'invalid:quorum_mismatch', 'valid:-'],
      ]);
      // Nobody who signed under another rule counts toward this one.
      expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_threshold_not_met', met: false, signed: [] });
    }
  });

  it('is invalid when one member signed under another rule than the rest', async () => {
    const other = signerEntry({ documentHash, signerId: 'signer-ben', quorum: { ...vectors.quorum, threshold: 1 } });
    const result = await check([ada, other, dee], vectors.groups);
    expect(brief(result)).toEqual(['invalid', 'quorum_mismatch', ['valid:-', 'invalid:quorum_mismatch', 'valid:-']]);
  });

  it('is invalid when the groups are cut out of the proof: the members signed as members', async () => {
    const result = await check(signed, undefined);
    expect(brief(result)).toEqual(['invalid', 'quorum_mismatch', ['invalid:quorum_mismatch', 'invalid:quorum_mismatch', 'valid:-']]);
    expect('groups' in result).toBe(false);
  });

  it('is invalid when a member is moved out of the group, or an outsider is counted into it', async () => {
    const without = await check(signed, [{ ...board(), threshold: 1, signed: ['signer-ben'] }]);
    expect(without.signers.map((s) => s.reason)).toEqual(['quorum_mismatch', 'quorum_mismatch', undefined]);
    // Dee signed a request that names no group.
    const padded = await check([ada, dee], [{ ...board(), signed: ['signer-ada', 'signer-dee'] }]);
    expect(brief(padded)).toEqual(['invalid', 'quorum_mismatch', ['valid:-', 'invalid:quorum_mismatch']]);
    expect(padded.groups![0]).toMatchObject({ met: false, signed: ['signer-ada'], notCounted: ['signer-dee'] });
  });

  it('is invalid when what a member signed about the group is not an object', async () => {
    const odd = signerEntry({ documentHash, signerId: 'signer-ben', quorum: [] as unknown as Json });
    const result = await check([ada, odd, dee], vectors.groups);
    expect(result.signers[1]).toMatchObject({ status: 'invalid', reason: 'quorum_mismatch', fields: [], keyBinding: null });
  });
});

describe('a list of groups that cannot be an honest account', () => {
  const refused = async (signers: Json[], groups: unknown) => {
    const result = await check(signers, groups);
    // Refused whole: nothing is reported as checked.
    expect(result.signers).toEqual([]);
    expect(result.proof).toBeNull();
    return [result.status, result.reason];
  };

  it('refuses a member who was not needed, declined or did not sign and is presented as a signer', async () => {
    for (const outcome of ['not_needed', 'declined', 'did_not_sign']) {
      const groups = [{ ...board(), notSigned: [{ signerId: 'signer-cy', name: 'Cy', outcome }] }];
      expect(await refused([ada, ben, cy, dee], groups)).toEqual(['invalid', 'group_non_signer_signed']);
    }
    // Also when they are in no group's count at all, only among the signers.
    const outsider = [{ ...board(), notSigned: [{ signerId: 'signer-dee', name: 'Dee', outcome: 'not_needed' }] }];
    expect(await refused(signed, outsider)).toEqual(['invalid', 'group_non_signer_signed']);
  });

  it('refuses a member listed twice: in one group, in two, or as signed and not signed', async () => {
    const twice = [{ ...board(), signed: ['signer-ada', 'signer-ada'], notSigned: [] }];
    expect(await refused(signed, twice)).toEqual(['invalid', 'group_member_duplicate']);
    const both = [{ ...board(), notSigned: [{ signerId: 'signer-ada', name: 'Ada', outcome: 'not_needed' }] }];
    expect(await refused(signed, both)).toEqual(['invalid', 'group_member_duplicate']);
    const absentTwice = [{ ...board(), signed: ['signer-ada'], notSigned: [board().notSigned[0], board().notSigned[0]] }];
    expect(await refused(signed, absentTwice)).toEqual(['invalid', 'group_member_duplicate']);
    const second = { ...board(), groupId: 'group-2', name: 'Officers', signed: ['signer-ada', 'signer-dee'], notSigned: [] };
    expect(await refused(signed, [board(), second])).toEqual(['invalid', 'group_member_duplicate']);
    const sameId = { ...board(), signed: ['signer-dee'], notSigned: [] };
    expect(await refused(signed, [board(), sameId])).toEqual(['invalid', 'group_member_duplicate']);
  });

  it('refuses a group that counts a signature the proof does not hold', async () => {
    expect(await refused([ada, dee], vectors.groups)).toEqual(['invalid', 'group_member_unknown']);
  });

  it('refuses a group that lists more members than its size', async () => {
    const crowded = [{ ...board(), size: 2 }];
    expect(await refused(signed, crowded)).toEqual(['invalid', 'group_size_mismatch']);
  });

  it('refuses what is not a list of groups, or a group missing a part', async () => {
    const { met: _met, ...noMet } = board();
    const { notSigned: _notSigned, ...noNotSigned } = board();
    for (const groups of [
      [],
      {},
      'Board',
      null,
      [null],
      [[]],
      [noMet],
      [noNotSigned],
      [{ ...board(), met: 'yes' }],
      [{ ...board(), threshold: 0 }],
      [{ ...board(), threshold: 4 }],
      [{ ...board(), threshold: 1.5 }],
      [{ ...board(), threshold: '2' }],
      [{ ...board(), size: 2 ** 53 }],
      [{ ...board(), groupId: '' }],
      [{ ...board(), name: null }],
      [{ ...board(), signed: 'signer-ada' }],
      [{ ...board(), signed: ['signer-ada', 7] }],
      [{ ...board(), notSigned: ['signer-cy'] }],
      [{ ...board(), notSigned: [{ signerId: 'signer-cy', name: 3, outcome: 'not_needed' }] }],
      [{ ...board(), notSigned: [{ name: 'Cy', outcome: 'not_needed' }] }],
      [{ ...board(), notSigned: [{ signerId: 'signer-cy', name: 'Cy' }] }],
    ]) {
      expect([JSON.stringify(groups), ...(await refused(signed, groups))]).toEqual([JSON.stringify(groups), 'invalid', 'groups_malformed']);
    }
  });

  it('does not pass a group that says something it does not know: unverifiable, never valid', async () => {
    for (const groups of [
      [{ ...board(), countsDeclinedAsSigned: true }],
      [{ ...board(), weights: { 'signer-ada': 2 } }],
      [{ ...board(), notSigned: [{ signerId: 'signer-cy', name: 'Cy', outcome: 'not_needed', signedLater: true }] }],
      [{ ...board(), notSigned: [{ signerId: 'signer-cy', name: 'Cy', outcome: 'signed_on_paper' }] }],
    ]) {
      expect(await refused(signed, groups)).toEqual(['unverifiable', 'groups_unsupported']);
    }
  });

  it('reads no more groups, and no larger a group, than its limits', async () => {
    const many = Array.from({ length: 101 }, (_, i) => ({ ...board(), groupId: `group-${i}` }));
    expect(await refused(signed, many)).toEqual(['unverifiable', 'proof_limits_exceeded']);
    expect(await refused(signed, [{ ...board(), size: 1001 }])).toEqual(['unverifiable', 'proof_limits_exceeded']);
  });

  it('never throws, whatever stands where the groups should be', async () => {
    for (const groups of [[Object.create(null)], 0, [undefined], [{ ...board(), signed: { length: 3 } }], [{ ...board(), notSigned: { length: 1 } }]]) {
      const result = await verifyProof(proofOf(documentHash, signed, { groups }), { original });
      expect(result.status).not.toBe('valid');
    }
  });
});

describe('a group member who signed from an email link', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const serverKeys = [{ ...publicKey.export({ format: 'jwk' }), kid: 'server-1', use: 'sig', alg: 'RS256' } as ServerKey];
  const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const guest = (signerId = 'signer-ben', email = 'ben@example.test', typedName = 'Ben') => {
    const signedPart = `${b64({ alg: 'RS256', kid: 'server-1', typ: 'bkey-docsign-guest+jws' })}.${b64({
      signingRequestBundleId: ENVELOPE_ID,
      signerId,
      documentHash,
      signerEmailSha256: sha256(email),
      typedName,
      method: 'email_link',
      signedAt: '2026-12-22T17:05:00.000Z',
    })}`;
    const attestationJws = `${signedPart}.${createSign('RSA-SHA256').update(signedPart).sign(privateKey).toString('base64url')}`;
    return { assurance: 'email_link', signerId, signerDid: null, typedName, attestationJws };
  };

  it('counts one mailbox once, under however many ids, and two mailboxes as two', async () => {
    // BKey's own records, both real: one address answered for two seats.
    const twice = await check([guest('signer-ada', 'ben@example.test', 'Ada'), guest(), dee], vectors.groups, { serverKeys });
    expect(brief(twice)).toEqual(['invalid', 'group_member_duplicate', ['valid:-', 'valid:-', 'valid:-']]);
    expect(twice.groups![0]).toMatchObject({
      status: 'invalid',
      reason: 'group_member_duplicate',
      met: false,
      signed: ['signer-ada'],
      notCounted: ['signer-ben'],
    });
    const two = await check([guest('signer-ada', 'ada@example.test', 'Ada'), guest(), dee], vectors.groups, { serverKeys });
    expect(brief(two)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
    expect(two.groups![0]).toMatchObject({ status: 'valid', met: true, signed: ['signer-ada', 'signer-ben'] });
  });

  it("counts on BKey's record, and says that record does not name the group's rule", async () => {
    const result = await check([ada, guest(), dee], vectors.groups, { serverKeys });
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: ['signer-ada', 'signer-ben'] });
    expect(result.groups![0]!.summary).toBe(`2 of 3 required; 2 signed (${ada.signerDid} and Ben (signed from an email link))`);
    expect(result.notChecked.map((c) => c.code)).toContain('group_rule_email_link');
  });

  it('does not say so when no counted member signed that way', async () => {
    const result = await check(signed, vectors.groups, { serverKeys });
    expect(result.notChecked.map((c) => c.code)).not.toContain('group_rule_email_link');
  });
});

describe('a forger with their own key', () => {
  it('cannot lower a threshold the honest members signed: their own signature is all that counts', async () => {
    // Mallory re-signs Ben's seat under a 1-of-3 rule and restates the group to match.
    const mallory = signerEntry({ documentHash, signerId: 'signer-ben', key: ed25519Key(), quorum: { ...vectors.quorum, threshold: 1 } });
    const result = await check([ada, mallory, dee], [{ ...board(), threshold: 1 }]);
    expect(result.status).toBe('invalid');
    expect(result.signers.map((s) => s.reason)).toEqual(['quorum_mismatch', undefined, undefined]);
  });
});

describe('one signer cannot be two members', () => {
  const seat = (signerId: string, key = ed25519Key(), did?: string) =>
    signerEntry({ documentHash, signerId, key, did, quorum: vectors.quorum });
  /** The same seat signed again by the same key over a payload that differs, so the two entries are not copies. */
  const again = (entry: Entry, key: ReturnType<typeof ed25519Key>, name: string) =>
    resign(entry, key, (payload) => {
      payload.signerName = name;
    });

  it('is invalid when one key signs for two seats: 2 of 3 is not met by one signer alone', async () => {
    // No honest member signed. Mallory has one key, takes two seats under
    // the group's own public rule, and lists both as signed.
    const mallory = ed25519Key();
    const first = seat('signer-ada', mallory);
    const second = again(seat('signer-ben', mallory), mallory, 'Ben');
    expect(second.signedMessage).not.toBe(first.signedMessage);
    const result = await check([first, second], vectors.groups);
    // Each entry is a sound signature in itself.
    expect(brief(result)).toEqual(['invalid', 'group_member_duplicate', ['valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({
      status: 'invalid',
      reason: 'group_member_duplicate',
      met: false,
      signed: ['signer-ada'],
      notCounted: ['signer-ben'],
    });
    expect(result.groups![0]!.summary).toBe(`2 of 3 required; 1 signed (${first.signerDid}); not reached`);
    expect(formatResult(result)[0]).toBe('This PDF: INVALID (group_member_duplicate)');
  });

  it('is invalid even when the threshold is met without the second seat', async () => {
    const key = ed25519Key();
    const one = seat('signer-ben', key);
    const two = again(seat('signer-cy', key), key, 'Cy');
    const result = await check([ada, one, two, dee], [{ ...board(), signed: ['signer-ada', 'signer-ben', 'signer-cy'], notSigned: [] }]);
    expect(result.status).toBe('invalid');
    expect(result.groups![0]).toMatchObject({ reason: 'group_member_duplicate', met: true, signed: ['signer-ada', 'signer-ben'], notCounted: ['signer-cy'] });
  });

  it('knows one key under two DIDs, and one DID under two keys', async () => {
    const key = ed25519Key();
    const other = ed25519Key();
    const own = seat('signer-ada', key);
    // A second DID whose document lists the same key.
    const alias = 'did:bkey:zAlias';
    const aliased = again(seat('signer-ben', key, alias), key, 'Ben');
    const resolveDid = async (did: string) => ({
      id: did,
      verificationMethod: [
        { id: `${did}#key-0`, publicKeyMultibase: key.publicKeyMultibase },
        { id: `${did}#key-0`, publicKeyMultibase: other.publicKeyMultibase },
      ],
      assertionMethod: [`${did}#key-0`],
    });
    const sameKey = await check([own, aliased], vectors.groups, { resolveDid });
    expect(sameKey.signers.map((s) => [s.status, s.keyBinding])).toEqual([['valid', 'self_certifying'], ['valid', 'resolved']]);
    expect(sameKey.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_member_duplicate', signed: ['signer-ada'] });
    // The same DID again, signing with another key its document lists.
    const rekeyed = again(seat('signer-ben', other, own.signerDid), other, 'Ben');
    const sameDid = await check([own, rekeyed], vectors.groups, { resolveDid });
    expect(sameDid.signers.map((s) => s.status)).toEqual(['valid', 'valid']);
    expect(sameDid.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_member_duplicate', signed: ['signer-ada'] });
  });

  it('still refuses the same id twice, and a signer who is no member', async () => {
    const sameId = await check(signed, [{ ...board(), signed: ['signer-ada', 'signer-ada'], notSigned: [] }]);
    expect([sameId.status, sameId.reason]).toEqual(['invalid', 'group_member_duplicate']);
    // Dee signed a request that names no group: counted into one, she does not count.
    const outsider = await check([ada, dee], [{ ...board(), signed: ['signer-ada', 'signer-dee'] }]);
    expect(outsider.status).toBe('invalid');
    expect(outsider.groups![0]).toMatchObject({ met: false, signed: ['signer-ada'], notCounted: ['signer-dee'] });
  });

  it('does not hold a member to the key of a signer outside the group', async () => {
    const key = ed25519Key();
    const member = seat('signer-ben', key);
    const outside = again(signerEntry({ documentHash, signerId: 'signer-dee', key }), key, 'Dee');
    const result = await check([ada, member, outside], vectors.groups);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true });
  });

  it('says what the count does not show', async () => {
    const result = await check(signed, vectors.groups);
    expect(result.notChecked.map((c) => c.code)).toContain('group_member_identity');
  });
});

describe('what the file cannot show about a group', () => {
  it('counts a seat filled by a key that was never a member: valid, and says membership was not checked', async () => {
    // Ada signs for real. Nobody signed for Cy's seat. Anyone holding the PDF
    // makes a key, signs a request naming this envelope, document and the
    // group's own public rule, and lists it under that seat.
    const stranger = signerEntry({ documentHash, signerId: 'signer-cy', key: ed25519Key(), quorum: vectors.quorum });
    const result = await check([ada, stranger], [{ ...board(), signed: ['signer-ada', 'signer-cy'], notSigned: [] }]);
    // Pinned, not endorsed: nothing in the file tells this from an honest proof.
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: ['signer-ada', 'signer-cy'] });
    const note = result.notChecked.find((c) => c.code === 'group_member_identity');
    expect(note?.text).toMatch(/^That a signer counted toward a group was a member of it, and that the signers counted are different people\./);
    expect(formatResult(result).join('\n')).toContain('  - That a signer counted toward a group was a member of it');
    // The stranger's DID is in the group's line for the reader to compare.
    expect(result.groups![0]!.summary).toContain(stranger.signerDid);
  });
});

describe('what a member signed about the group, beyond what this package knows', () => {
  it('is unverifiable, never counted: an unknown member of the signed rule could change the rule', async () => {
    const weighted = { ...vectors.quorum, weight: 2 };
    const heavy = signerEntry({ documentHash, signerId: 'signer-ben', quorum: weighted });
    const result = await check([ada, heavy, dee], vectors.groups);
    expect(brief(result)).toEqual(['unverifiable', 'groups_unsupported', ['valid:-', 'unverifiable:groups_unsupported', 'valid:-']]);
    expect(result.signers[1]).toMatchObject({ groupId: 'group-1', keyBinding: null, fields: [] });
    expect(result.groups![0]).toMatchObject({
      status: 'unverifiable',
      reason: 'group_threshold_unconfirmed',
      met: false,
      signed: ['signer-ada'],
      notCounted: ['signer-ben'],
    });
  });

  it('does not let an unknown member pass a seat even when the threshold is met without it', async () => {
    const vetoed = signerEntry({ documentHash, signerId: 'signer-cy', quorum: { ...vectors.quorum, veto: true } });
    const result = await check([ada, ben, vetoed, dee], [{ ...board(), signed: ['signer-ada', 'signer-ben', 'signer-cy'], notSigned: [] }]);
    expect(result.status).toBe('unverifiable');
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: ['signer-ada', 'signer-ben'], notCounted: ['signer-cy'] });
  });

  it('is still a mismatch, not unknown, when a member it does know disagrees', async () => {
    const both = signerEntry({ documentHash, signerId: 'signer-ben', quorum: { ...vectors.quorum, threshold: 1, weight: 2 } });
    const result = await check([ada, both, dee], vectors.groups);
    expect(result.signers[1]).toMatchObject({ status: 'invalid', reason: 'quorum_mismatch' });
  });
});

describe('signers in no group', () => {
  it('reports one key under two ids as two entries naming one DID: the proof never said how many had to sign', async () => {
    const key = ed25519Key();
    const first = signerEntry({ documentHash, signerId: 'row-1', key });
    const second = resign(signerEntry({ documentHash, signerId: 'row-2', key }), key, (payload) => {
      payload.signerName = 'Again';
    });
    const result = await check([first, second], undefined);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
    expect(result.signers[0]!.signerDid).toBe(result.signers[1]!.signerDid);
    expect(result.notChecked.map((c) => c.code)).toContain('everyone_signed');
  });
});
