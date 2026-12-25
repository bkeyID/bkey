// copyright © 2026 bkey inc. all rights reserved.
//
// Signer groups: "any M of these N must sign". The people, the group and
// the ids are those of the BKey server's vectors
// (test/fixtures/doc-signing-quorum-cases.json, which quorum-vectors.test.ts
// runs as they stand). Here the requests are signed with keys made for the
// test, each member's request carrying the `quorum` the server puts in it,
// so that every part of a proof can be changed and signed again.

import { createSign, generateKeyPairSync } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ed25519Key } from '../test/keys.js';
import { ENVELOPE_ID, membersHash, proofOf, resign, sha256, signerEntry, type Entry, type Seat } from '../test/proofs.js';
import { blankPdf, pdfWithProof } from '../test/support.js';
import type { ServerKey } from './attestation.js';
import { main, type CliIo } from './cli.js';
import { formatResult } from './format.js';
import { groupSummary, membersHashOf } from './groups.js';
import type { VerifyOptions, VerifyResult } from './types.js';
import { verifyPdf, verifyProof } from './verify.js';

type Json = Record<string, unknown>;
type Group = Json & { groupId: string; name: string; signed: string[]; notSigned: Json[]; members: Seat[]; membersHash: string };

const GROUP = '44444444-4444-4444-8444-444444444444';
const GROUP2 = '44444445-4444-4444-8444-444444444444';
const ADA = '55555551-5555-4555-8555-555555555555';
const BEN = '55555552-5555-4555-8555-555555555555';
const CY = '55555553-5555-4555-8555-555555555555';
const DEE = '55555554-5555-4555-8555-555555555555';

const original = await blankPdf();
const documentHash = sha256(original);

const keys: Record<string, ReturnType<typeof ed25519Key>> = { [ADA]: ed25519Key(), [BEN]: ed25519Key(), [CY]: ed25519Key(), [DEE]: ed25519Key() };
const didOf = (id: string) => `did:bkey:${keys[id]!.publicKeyMultibase}`;
/** A seat named by DID, and a list of seats in the one order allowed. */
const seat = (signerId: string, did: string): Seat => ({ signerId, kind: 'did', value: did });
const inOrder = (seats: Seat[]) => [...seats].sort((a, b) => (a.signerId < b.signerId ? -1 : 1));
const MEMBERS = [seat(ADA, didOf(ADA)), seat(BEN, didOf(BEN)), seat(CY, didOf(CY))];

/** The group as the server states it in the proof: Ada and Ben signed for the Board, Cy was not needed. */
const board = (): Group => ({
  groupId: GROUP,
  name: 'Board',
  threshold: 2,
  size: 3,
  met: true,
  signed: [ADA, BEN],
  notSigned: [{ signerId: CY, name: 'Cy', outcome: 'not_needed' }],
  members: structuredClone(MEMBERS),
  membersHash: membersHash(GROUP, MEMBERS),
});
/** The group with other members named, and the hash of those: what someone rewriting the proof can do. */
const boardOf = (members: Seat[], change: Json = {}): Group => {
  const group = { ...board(), ...change, members } as Group;
  return { ...group, membersHash: membersHash(group.groupId, members) };
};
/** What a member of `group` signs: `quorum` in their request, or in BKey's record of an email-link signing. */
const ruleOf = (group: Group) => ({
  groupId: group.groupId,
  groupName: group.name,
  threshold: group.threshold,
  size: group.size,
  membersHash: group.membersHash,
});
const QUORUM = ruleOf(board());
const all = { groups: [board()], quorum: QUORUM };

/** The summary lines of the server's public check (its docs/specs/doc-signing-quorum-v1.md). */
const SUMMARIES = [
  { threshold: 2, size: 3, signed: ['Ada', 'Ben'], summary: '2 of 3 required; 2 signed (Ada and Ben)' },
  { threshold: 2, size: 3, signed: ['Ada', 'Ben', 'Cy'], summary: '2 of 3 required; 3 signed (Ada, Ben and Cy)' },
  { threshold: 2, size: 3, signed: ['Ada'], summary: '2 of 3 required; 1 signed (Ada); not reached' },
];

/** One signed entry per person, whoever the proof then lists. Members sign the group's rule. */
const entryOf = Object.fromEntries(
  [ADA, BEN, CY, DEE].map((id) => [
    id,
    signerEntry({ documentHash, signerId: id, key: keys[id], ...(id === DEE ? {} : { quorum: QUORUM }) }),
  ]),
) as Record<string, Entry>;
const [ada, ben, cy, dee] = [ADA, BEN, CY, DEE].map((id) => entryOf[id]!) as [Entry, Entry, Entry, Entry];
/** The server's proof: Ada and Ben signed for the Board, Cy was not needed, Dee is in no group. */
const signed = [ada, ben, dee];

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

describe('expected signers and a signer group', () => {
  const dids = (...ids: string[]) => ({ expectedSigners: ids.map(didOf) });

  it('is valid when the members who signed and every other signer are named; the group is counted as ever', async () => {
    const result = await check(signed, all.groups, dids(ADA, BEN, DEE));
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
    expect(result.groups).toEqual((await check(signed, all.groups)).groups);
  });

  it('does not count a member who did not sign, though the group names them and is met without them', async () => {
    const result = await check(signed, all.groups, dids(ADA, BEN, CY, DEE));
    expect(brief(result)).toEqual(['invalid', 'expected_signer_missing', ['valid:-', 'valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', signed: [ADA, BEN] });
  });

  it('reports a member who signed and was not named, and leaves the group valid', async () => {
    const result = await check(signed, all.groups, dids(ADA, DEE));
    expect(brief(result)).toEqual(['unverifiable', 'signer_not_expected', ['valid:-', 'unverifiable:signer_not_expected', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: [ADA, BEN] });
  });
});

describe("the server's vector: 2 of 3 required, 2 signed, one not needed", () => {
  it('is valid, and reports the group from the signatures it counted', async () => {
    const result = await check(signed, all.groups);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
    expect(result.proof?.version).toBe(2);
    expect(result.groups).toEqual([
      {
        status: 'valid',
        groupId: GROUP,
        name: 'Board',
        threshold: 2,
        size: 3,
        met: true,
        signed: [ADA, BEN],
        notCounted: [],
        seatUnconfirmed: [],
        notSigned: [{ signerId: CY, name: 'Cy', outcome: 'not_needed' }],
        members: MEMBERS,
        membersHash: QUORUM.membersHash,
        summary: `2 of 3 required; 2 signed (${ada.signerDid} and ${ben.signerDid})`,
      },
    ]);
    expect(result.signers.map((s) => s.groupId)).toEqual([GROUP, GROUP, undefined]);
    expect(result.checked.map((c) => c.code)).toContain('groups');
    expect(result.notChecked.map((c) => c.code)).toEqual(expect.arrayContaining(['group_members', 'everyone_signed']));
  });

  it('never lists the member who was not needed among the signers, in the result or in the text', async () => {
    const result = await check(signed, all.groups);
    expect(result.signers.map((s) => s.signerId)).toEqual([ADA, BEN, DEE]);
    const lines = formatResult(result, 'board.pdf');
    const signersAt = lines.indexOf('Signers:');
    const groupsAt = lines.indexOf('Signer groups:');
    expect(signersAt).toBeGreaterThan(0);
    expect(groupsAt).toBeGreaterThan(signersAt);
    // As a word: a DID is random letters and may hold "Cy" inside it.
    expect(lines.slice(signersAt, groupsAt).join('\n')).not.toMatch(new RegExp(`\\bCy\\b|${CY}`));
    expect(lines[groupsAt + 1]).toBe(`  Board: 2 of 3 required; 2 signed (${ada.signerDid} and ${ben.signerDid}): valid`);
    expect(lines[groupsAt + 2]).toBe('     Did not sign, as the proof says: Cy (not needed)');
    expect(lines).toContain('     One of the signer group Board: any 2 of its 3 members had to sign.');
  });

  it("writes the summary line in the public check's words", () => {
    for (const { threshold, size, signed: names, summary } of SUMMARIES) {
      expect(groupSummary(threshold, size, names)).toBe(summary);
    }
  });

  it('counts a signature beyond the threshold: 2 of 3 required; 3 signed', async () => {
    const result = await check([ada, ben, cy, dee], [{ ...board(), signed: [ADA, BEN, CY], notSigned: [] }]);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: [ADA, BEN, CY] });
    expect(result.groups![0]!.summary).toMatch(/^2 of 3 required; 3 signed \(/);
  });

  it('prints the group with --json and in text, and exits 0', async () => {
    const files: Record<string, Uint8Array> = {
      'board-signed.pdf': await pdfWithProof(proofOf(documentHash, signed, { groups: all.groups }), { original }),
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
    const plain = signerEntry({ documentHash, signerId: DEE });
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
    const notSigned = [
      { signerId: BEN, name: 'Ben', outcome: 'did_not_sign' },
      { signerId: CY, name: 'Cy', outcome: 'not_needed' },
    ];
    const result = await check([ada, dee], [{ ...board(), met: true, signed: [ADA], notSigned }]);
    expect(brief(result)).toEqual(['invalid', 'group_threshold_not_met', ['valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_threshold_not_met', met: false, signed: [ADA] });
    expect(result.groups![0]!.summary).toBe(`2 of 3 required; 1 signed (${ada.signerDid}); not reached`);
    expect(formatResult(result)[0]).toBe('This PDF: INVALID (group_threshold_not_met)');
  });

  it('does not count a member whose signature fails, and is invalid', async () => {
    const forged = { ...ben, signatureValue: ada.signatureValue.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) };
    const result = await check([ada, forged, dee], all.groups);
    expect(brief(result)).toEqual(['invalid', 'bad_signature', ['valid:-', 'invalid:bad_signature', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({
      status: 'invalid',
      reason: 'group_threshold_not_met',
      met: false,
      signed: [ADA],
      notCounted: [BEN],
    });
    expect(formatResult(result)).toContain(`     Listed as signed, not counted: ${ben.signerDid}`);
  });

  it('is invalid when any signature present fails, even with the threshold met by others', async () => {
    const forged = { ...cy, signedMessage: cy.signedMessage.replace('Lease', 'Loan') };
    const result = await check([ada, ben, forged, dee], [{ ...board(), signed: [ADA, BEN, CY], notSigned: [] }]);
    expect(result.status).toBe('invalid');
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: [ADA, BEN], notCounted: [CY] });
  });

  it('is unverifiable, not a pass, when the threshold is reached only with signatures that could not be checked', async () => {
    const guest = { assurance: 'email_link', signerId: BEN, signerDid: null, typedName: 'Ben', attestationJws: 'a.b.c' };
    const result = await check([ada, guest, dee], all.groups);
    expect(brief(result)).toEqual(['unverifiable', 'server_key_required', ['valid:-', 'unverifiable:server_key_required', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'unverifiable', reason: 'group_threshold_unconfirmed', met: false, notCounted: [BEN] });
  });

  it('refuses a proof that itself says a group fell short', async () => {
    const result = await check(signed, [{ ...board(), met: false }]);
    expect(result.status).toBe('invalid');
    expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_threshold_not_met', met: true });
  });
});

describe('a group whose account disagrees with what its members signed', () => {
  const restated = (change: Json) => check(signed, [{ ...board(), ...change }]);

  it('is invalid when the proof states another threshold, name, id or size than the members signed', async () => {
    const fourth = { signerId: DEE, name: 'Dee', outcome: 'did_not_sign' };
    for (const groups of [
      [{ ...board(), threshold: 1 }],
      [{ ...board(), threshold: 3 }],
      [{ ...board(), name: 'Bored' }],
      // Another id, or a member more, with the members hash made to match.
      [boardOf(MEMBERS, { groupId: GROUP2 })],
      [boardOf([...MEMBERS, seat(DEE, didOf(DEE))], { size: 4, notSigned: [...board().notSigned, fourth] })],
    ]) {
      const result = await check([ada, ben], groups);
      expect([JSON.stringify(groups), ...brief(result)]).toEqual([
        JSON.stringify(groups),
        'invalid',
        'quorum_mismatch',
        ['invalid:quorum_mismatch', 'invalid:quorum_mismatch'],
      ]);
      // Nobody who signed under another rule counts toward this one, and one such member refuses the group.
      expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'quorum_mismatch', met: false, signed: [] });
    }
  });

  it('is invalid when a member signed the same rule with another list of members', async () => {
    const others = membersHash(GROUP, [seat(ADA, didOf(ADA)), seat(BEN, didOf(BEN)), seat(CY, didOf(DEE))]);
    const other = signerEntry({ documentHash, signerId: BEN, key: keys[BEN], quorum: { ...QUORUM, membersHash: others } });
    const result = await check([ada, other, dee], all.groups);
    expect(brief(result)).toEqual(['invalid', 'quorum_mismatch', ['valid:-', 'invalid:quorum_mismatch', 'valid:-']]);
    const { membersHash: _none, ...four } = QUORUM;
    const older = signerEntry({ documentHash, signerId: BEN, key: keys[BEN], quorum: four });
    expect(brief(await check([ada, older, dee], all.groups))).toEqual([
      'invalid',
      'quorum_mismatch',
      ['valid:-', 'invalid:quorum_mismatch', 'valid:-'],
    ]);
  });

  it('is invalid when one member signed under another rule than the rest', async () => {
    const other = signerEntry({ documentHash, signerId: BEN, key: keys[BEN], quorum: { ...QUORUM, threshold: 1 } });
    const result = await check([ada, other, dee], all.groups);
    expect(brief(result)).toEqual(['invalid', 'quorum_mismatch', ['valid:-', 'invalid:quorum_mismatch', 'valid:-']]);
    // As in the server's check: one member out of place refuses the group.
    expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'quorum_mismatch', signed: [ADA], notCounted: [BEN] });
  });

  it('is invalid when the groups are cut out of the proof: the members signed as members', async () => {
    const result = await check(signed, undefined);
    expect(brief(result)).toEqual(['invalid', 'quorum_mismatch', ['invalid:quorum_mismatch', 'invalid:quorum_mismatch', 'valid:-']]);
    expect('groups' in result).toBe(false);
  });

  it('is invalid when a member is moved out of the group, or an outsider is counted into it', async () => {
    // Ada is written out of the group: its members are restated as Ben and Cy.
    const smaller = boardOf([seat(BEN, didOf(BEN)), seat(CY, didOf(CY))], { threshold: 1, size: 2, signed: [BEN] });
    const without = await check(signed, [smaller]);
    expect(without.signers.map((s) => s.reason)).toEqual(['quorum_mismatch', 'quorum_mismatch', undefined]);
    // Dee signed a request that names no group. Listed in Ben's place with the members left as they were, the
    // account is not of those members; with the members restated to name her, nobody signed that list.
    const kept = await check([ada, dee], [{ ...board(), signed: [ADA, DEE] }]);
    expect([kept.status, kept.reason, kept.groups]).toEqual(['invalid', 'group_members_mismatch', undefined]);
    const restated = boardOf(inOrder([seat(ADA, didOf(ADA)), seat(DEE, didOf(DEE)), seat(CY, didOf(CY))]), { signed: [ADA, DEE] });
    const padded = await check([ada, dee], [restated]);
    expect(brief(padded)).toEqual(['invalid', 'quorum_mismatch', ['invalid:quorum_mismatch', 'invalid:quorum_mismatch']]);
    expect(padded.groups![0]).toMatchObject({ met: false, signed: [], notCounted: [ADA, DEE] });
  });

  it('is invalid when what a member signed about the group is not an object', async () => {
    const odd = signerEntry({ documentHash, signerId: BEN, key: keys[BEN], quorum: [] as unknown as Json });
    const result = await check([ada, odd, dee], all.groups);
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
      const groups = [{ ...board(), notSigned: [{ signerId: CY, name: 'Cy', outcome }] }];
      expect(await refused([ada, ben, cy, dee], groups)).toEqual(['invalid', 'group_non_signer_signed']);
    }
    // Someone who is no member at all, listed as a member who did not sign.
    const outsider = [{ ...board(), notSigned: [{ signerId: DEE, name: 'Dee', outcome: 'not_needed' }] }];
    expect(await refused(signed, outsider)).toEqual(['invalid', 'group_members_mismatch']);
  });

  it('refuses a member listed twice: in one group, in two, or as signed and not signed', async () => {
    const twice = [{ ...board(), signed: [ADA, ADA], notSigned: [] }];
    expect(await refused(signed, twice)).toEqual(['invalid', 'group_member_duplicate']);
    const both = [{ ...board(), notSigned: [{ signerId: ADA, name: 'Ada', outcome: 'not_needed' }] }];
    expect(await refused(signed, both)).toEqual(['invalid', 'group_member_duplicate']);
    const absentTwice = [{ ...board(), signed: [ADA], notSigned: [board().notSigned[0], board().notSigned[0]] }];
    expect(await refused(signed, absentTwice)).toEqual(['invalid', 'group_member_duplicate']);
    const second = boardOf(MEMBERS, { groupId: GROUP2, name: 'Officers', signed: [ADA, DEE], notSigned: [] });
    expect(await refused(signed, [board(), second])).toEqual(['invalid', 'group_member_duplicate']);
    const sameId = { ...board(), signed: [DEE], notSigned: [] };
    expect(await refused(signed, [board(), sameId])).toEqual(['invalid', 'group_member_duplicate']);
  });

  it('refuses a group that counts a signature the proof does not hold', async () => {
    expect(await refused([ada, dee], all.groups)).toEqual(['invalid', 'group_member_unknown']);
  });

  it('refuses a group that does not account for each member once: more than its size, or fewer', async () => {
    expect(await refused(signed, [{ ...board(), size: 2 }])).toEqual(['invalid', 'group_size_mismatch']);
    expect(await refused(signed, [{ ...board(), size: 4 }])).toEqual(['invalid', 'group_size_mismatch']);
    // Cy is in neither list.
    expect(await refused(signed, [{ ...board(), notSigned: [] }])).toEqual(['invalid', 'group_size_mismatch']);
  });

  it('refuses a group that does not say who its members are: there is no older form to read', async () => {
    const { members: _members, ...noMembers } = board();
    const { membersHash: _hash, ...noHash } = board();
    const { members: _m, membersHash: _h, ...neither } = board();
    for (const group of [noMembers, noHash, neither]) {
      expect(await refused(signed, [group])).toEqual(['invalid', 'group_members_missing']);
    }
    for (const group of [
      { ...board(), members: 'Ada, Ben, Cy' },
      { ...board(), members: null },
      { ...board(), membersHash: 5 },
      { ...board(), members: [MEMBERS[0], null, MEMBERS[2]] },
      { ...board(), members: [MEMBERS[0], MEMBERS[1], { ...MEMBERS[2], value: 7 }] },
      { ...board(), members: [MEMBERS[0], MEMBERS[1], { signerId: CY, kind: 'did' }] },
    ]) {
      expect([JSON.stringify(group), ...(await refused(signed, [group]))]).toEqual([JSON.stringify(group), 'invalid', 'groups_malformed']);
    }
  });

  it('makes the members hash again and refuses a group whose stated hash is not it', async () => {
    const others = [MEMBERS[0]!, MEMBERS[1]!, seat(CY, didOf(DEE))];
    for (const group of [
      // The members changed and the hash left, and the other way round.
      { ...board(), members: others },
      { ...board(), membersHash: membersHash(GROUP, others) },
      { ...board(), membersHash: `sha256:${'0'.repeat(64)}` },
      { ...board(), membersHash: board().membersHash.toUpperCase().replace('SHA256', 'sha256') },
      { ...board(), membersHash: 'sha256:' },
      // The hash of the same members under another group's id.
      { ...board(), membersHash: membersHash(GROUP2, MEMBERS) },
    ]) {
      expect([JSON.stringify(group), ...(await refused(signed, [group]))]).toEqual([
        JSON.stringify(group),
        'invalid',
        'group_members_hash_mismatch',
      ]);
    }
  });

  it('refuses members not written the one way their hash allows, though the stated hash is the hash of what is written', async () => {
    const [a, b, c] = MEMBERS as [Seat, Seat, Seat];
    const mail = sha256('cy@example.test');
    const lists: Record<string, Seat[]> = {
      'out of order': [c, b, a],
      'one member twice': [a, a, b, c],
      'two lines in one value': [{ ...a, value: `${a.value}\n${b.signerId} did ${b.value}` }, c],
      'a space after a DID': [a, b, { ...c, value: `${c.value} ` }],
      'a space inside a DID': [a, b, { ...c, value: c.value.replace('did:bkey:', 'did:bkey: ') }],
      'a signer id in capitals': [a, b, { ...c, signerId: c.signerId.replace('55555553', 'ABCDEF53') }],
      'a signer id that is no UUID': [{ ...a, signerId: 'signer-ada' }, b, c],
      'a signer id with a space after it': [a, b, { ...c, signerId: `${c.signerId} ` }],
      'a DID with no method': [a, b, { ...c, value: 'did::abc' }],
      'a value that is no DID': [a, b, { ...c, value: 'cy@example.test' }],
      'an address not hashed': [a, b, { signerId: CY, kind: 'email', value: 'cy@example.test' }],
      'an address hash in capitals': [a, b, { signerId: CY, kind: 'email', value: mail.toUpperCase() }],
      'an address hash too short': [a, b, { signerId: CY, kind: 'email', value: mail.slice(1) }],
      'a DID where the hash of an address belongs': [a, b, { signerId: CY, kind: 'email', value: c.value }],
      'the hash of an address where a DID belongs': [a, b, { signerId: CY, kind: 'did', value: mail }],
    };
    for (const [what, members] of Object.entries(lists)) {
      // Never hashed by the package itself.
      expect([what, membersHashOf(GROUP, members)]).toEqual([what, null]);
      expect([what, ...(await refused(signed, [boardOf(members)]))]).toEqual([what, 'invalid', 'group_members_malformed']);
    }
    // A group id that is no lowercase UUID makes every line of the text suspect too.
    for (const groupId of ['board', GROUP.replace('44444444', 'ABCDEF44'), `${GROUP}\n`, ` ${GROUP}`]) {
      expect(membersHashOf(groupId, MEMBERS)).toBeNull();
      expect([groupId, ...(await refused(signed, [boardOf(MEMBERS, { groupId })]))]).toEqual([groupId, 'invalid', 'group_members_malformed']);
    }
  });

  it('refuses members who are not exactly the members accounted for', async () => {
    // A fourth member named whom the account leaves out, and one named in a listed member's place.
    const four = boardOf([...MEMBERS, seat(DEE, didOf(DEE))]);
    expect(await refused([ada, ben], [four])).toEqual(['invalid', 'group_members_mismatch']);
    const swapped = boardOf([MEMBERS[0]!, MEMBERS[1]!, seat(DEE, didOf(CY))]);
    expect(await refused([ada, ben], [swapped])).toEqual(['invalid', 'group_members_mismatch']);
    const two = boardOf([MEMBERS[0]!, MEMBERS[1]!]);
    expect(await refused([ada, ben], [two])).toEqual(['invalid', 'group_members_mismatch']);
  });

  it('accepts a seat named by the hash of an address, and makes the same hash as the server for it', async () => {
    const members = [MEMBERS[0]!, MEMBERS[1]!, { signerId: CY, kind: 'email' as const, value: sha256('cy@example.test') }];
    expect(membersHashOf(GROUP, members)).toBe(membersHash(GROUP, members));
    const group = boardOf(members);
    const sign = (id: string) => signerEntry({ documentHash, signerId: id, key: keys[id], quorum: ruleOf(group) });
    const result = await check([sign(ADA), sign(BEN)], [group]);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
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
      [{ ...board(), signed: ADA }],
      [{ ...board(), signed: [ADA, 7] }],
      [{ ...board(), notSigned: [CY] }],
      [{ ...board(), notSigned: [{ signerId: CY, name: 3, outcome: 'not_needed' }] }],
      [{ ...board(), notSigned: [{ name: 'Cy', outcome: 'not_needed' }] }],
      [{ ...board(), notSigned: [{ signerId: CY, name: 'Cy' }] }],
    ]) {
      expect([JSON.stringify(groups), ...(await refused(signed, groups))]).toEqual([JSON.stringify(groups), 'invalid', 'groups_malformed']);
    }
  });

  it('does not pass a group that says something it does not know: unverifiable, never valid', async () => {
    for (const groups of [
      [{ ...board(), countsDeclinedAsSigned: true }],
      [{ ...board(), weights: { [ADA]: 2 } }],
      [{ ...board(), notSigned: [{ signerId: CY, name: 'Cy', outcome: 'not_needed', signedLater: true }] }],
      [{ ...board(), notSigned: [{ signerId: CY, name: 'Cy', outcome: 'signed_on_paper' }] }],
      // A member named in a way, or by a hash, this package does not know.
      [{ ...board(), members: [MEMBERS[0], MEMBERS[1], { signerId: CY, kind: 'phone', value: '+15550100' }] }],
      [{ ...board(), members: [MEMBERS[0], MEMBERS[1], { ...MEMBERS[2], weight: 2 }] }],
      [{ ...board(), membersHash: board().membersHash.replace('sha256:', 'sha3-256:') }],
      [{ ...board(), membersHash: board().membersHash.replace('sha256:', '') }],
    ]) {
      expect(await refused(signed, groups)).toEqual(['unverifiable', 'groups_unsupported']);
    }
  });

  it('reads no more groups, and no larger a group, than its limits', async () => {
    const many = Array.from({ length: 101 }, (_, i) => ({ ...board(), groupId: `44444444-4444-4444-8444-${String(i).padStart(12, '0')}` }));
    expect(await refused(signed, many)).toEqual(['unverifiable', 'proof_limits_exceeded']);
    expect(await refused(signed, [{ ...board(), size: 1001 }])).toEqual(['unverifiable', 'proof_limits_exceeded']);
    const crowd = Array.from({ length: 1001 }, () => MEMBERS[0]);
    expect(await refused(signed, [{ ...board(), members: crowd }])).toEqual(['unverifiable', 'proof_limits_exceeded']);
  });

  it('never throws, whatever stands where the groups should be', async () => {
    for (const groups of [[Object.create(null)], 0, [undefined], [{ ...board(), signed: { length: 3 } }], [{ ...board(), notSigned: { length: 1 } }], [{ ...board(), members: { length: 3 } }], [{ ...board(), members: [Object.create(null)] }]]) {
      const result = await verifyProof(proofOf(documentHash, signed, { groups }), { original });
      expect(result.status).not.toBe('valid');
    }
  });
});

describe('a group member who signed from an email link', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const serverKeys = [{ ...publicKey.export({ format: 'jwk' }), kid: 'server-1', use: 'sig', alg: 'RS256' } as ServerKey];
  const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const BEN_MAIL = 'ben@example.test';
  const mailSeat = (signerId: string, email: string): Seat => ({ signerId, kind: 'email', value: sha256(email) });
  /** Ben was invited by address; Ada and Cy have accounts. */
  const mixed = boardOf([seat(ADA, didOf(ADA)), mailSeat(BEN, BEN_MAIL), seat(CY, didOf(CY))]);
  const signs = (id: string, group: Group) => signerEntry({ documentHash, signerId: id, key: keys[id], quorum: ruleOf(group) });
  /** BKey's record of a signing with no key, signed with the server's key. `quorum`: the member the record holds for a group member. */
  const guest = (
    signerId: string,
    email: string,
    quorum: unknown,
    typedName = 'Ben',
    kind: { typ: string; method: string; vouchedBy?: string } = { typ: 'bkey-docsign-guest+jws', method: 'email_link' },
  ) => {
    const signedPart = `${b64({ alg: 'RS256', kid: 'server-1', typ: kind.typ })}.${b64({
      signingRequestBundleId: ENVELOPE_ID,
      signerId,
      documentHash,
      signerEmailSha256: sha256(email),
      typedName,
      method: kind.method,
      ...(kind.vouchedBy ? { vouchedBy: kind.vouchedBy } : {}),
      signedAt: '2026-12-22T17:05:00.000Z',
      ...(quorum === undefined ? {} : { quorum }),
    })}`;
    const attestationJws = `${signedPart}.${createSign('RSA-SHA256').update(signedPart).sign(privateKey).toString('base64url')}`;
    return { assurance: kind.method, signerId, signerDid: null, typedName, attestationJws };
  };

  it("counts them when BKey's record names the group's rule and members, and their address is the seat's", async () => {
    const result = await check([signs(ADA, mixed), guest(BEN, BEN_MAIL, ruleOf(mixed)), dee], [mixed], { serverKeys });
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: [ADA, BEN], notCounted: [], seatUnconfirmed: [] });
    expect(result.groups![0]!.summary).toBe(`2 of 3 required; 2 signed (${ada.signerDid} and Ben (signed from an email link))`);
    // Said before the record named the rule; no longer true, and no longer said.
    expect(result.notChecked.map((c) => c.code)).not.toContain('group_rule_email_link');
    expect(result.checked.find((c) => c.code === 'groups')?.text).toContain("BKey's record for a member who signed from an email link");
  });

  it('does not count a record that names no group, another rule or another list of members', async () => {
    const others = membersHash(GROUP, [seat(ADA, didOf(ADA)), mailSeat(BEN, 'mallory@example.test'), seat(CY, didOf(CY))]);
    for (const quorum of [
      undefined,
      null,
      {},
      { ...ruleOf(mixed), threshold: 1 },
      { ...ruleOf(mixed), groupName: 'Bored' },
      { ...ruleOf(mixed), groupId: GROUP2 },
      { ...ruleOf(mixed), size: 4 },
      { ...ruleOf(mixed), membersHash: others },
      // The rule Ada would sign for the group with Ben named by a DID: not this group's members.
      QUORUM,
    ]) {
      const result = await check([signs(ADA, mixed), guest(BEN, BEN_MAIL, quorum), dee], [mixed], { serverKeys });
      expect([JSON.stringify(quorum), ...brief(result)]).toEqual([
        JSON.stringify(quorum),
        'invalid',
        'quorum_mismatch',
        ['valid:-', 'invalid:quorum_mismatch', 'valid:-'],
      ]);
      expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'quorum_mismatch', met: false, signed: [ADA], notCounted: [BEN] });
    }
  });

  it('is unverifiable, never counted, when the record says something about the group this package does not know', async () => {
    const result = await check([signs(ADA, mixed), guest(BEN, BEN_MAIL, { ...ruleOf(mixed), weight: 2 }), dee], [mixed], { serverKeys });
    expect(brief(result)).toEqual(['unverifiable', 'groups_unsupported', ['valid:-', 'unverifiable:groups_unsupported', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'unverifiable', met: false, signed: [ADA] });
  });

  it('is invalid when the record of a signer in no group names one', async () => {
    const result = await check([ada, ben, guest(DEE, 'dee@example.test', QUORUM, 'Dee')], all.groups, { serverKeys });
    expect(brief(result)).toEqual(['invalid', 'quorum_mismatch', ['valid:-', 'valid:-', 'invalid:quorum_mismatch']]);
    // And with no groups in the proof at all: the list was removed.
    const cut = await check([guest(DEE, 'dee@example.test', QUORUM, 'Dee')], undefined, { serverKeys });
    expect(brief(cut)).toEqual(['invalid', 'quorum_mismatch', ['invalid:quorum_mismatch']]);
  });

  it('counts them only in their own seat: the address in the record is the one the members name', async () => {
    // BKey's record is real and names the rule, but it is of another mailbox than the seat's.
    const other = await check([signs(ADA, mixed), guest(BEN, 'mallory@example.test', ruleOf(mixed)), dee], [mixed], { serverKeys });
    expect(brief(other)).toEqual(['invalid', 'group_seat_mismatch', ['valid:-', 'invalid:group_seat_mismatch', 'valid:-']]);
    expect(other.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_seat_mismatch', signed: [ADA], notCounted: [BEN] });
    // A seat named by DID is not filled by somebody who signed from an email link.
    const inDidSeat = await check([ada, guest(BEN, BEN_MAIL, QUORUM), dee], all.groups, { serverKeys });
    expect(brief(inDidSeat)).toEqual(['invalid', 'group_seat_mismatch', ['valid:-', 'invalid:group_seat_mismatch', 'valid:-']]);
  });

  it('reads nothing from a record it could not check: unverifiable, not a pass and not a mismatch', async () => {
    const result = await check([signs(ADA, mixed), guest(BEN, 'mallory@example.test', { threshold: 0 }), dee], [mixed]);
    expect(brief(result)).toEqual(['unverifiable', 'server_key_required', ['valid:-', 'unverifiable:server_key_required', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'unverifiable', reason: 'group_threshold_unconfirmed', met: false, notCounted: [BEN] });
  });

  it('counts one mailbox once, under however many ids, and two mailboxes as two', async () => {
    // BKey's own records, both real: one address named for two seats, and answering for both.
    const one = boardOf([mailSeat(ADA, BEN_MAIL), mailSeat(BEN, BEN_MAIL), seat(CY, didOf(CY))]);
    const twice = await check([guest(ADA, BEN_MAIL, ruleOf(one), 'Ada'), guest(BEN, BEN_MAIL, ruleOf(one)), dee], [one], { serverKeys });
    expect(brief(twice)).toEqual(['invalid', 'group_member_duplicate', ['valid:-', 'valid:-', 'valid:-']]);
    expect(twice.groups![0]).toMatchObject({
      status: 'invalid',
      reason: 'group_member_duplicate',
      met: false,
      signed: [ADA],
      notCounted: [BEN],
    });
    const both = boardOf([mailSeat(ADA, 'ada@example.test'), mailSeat(BEN, BEN_MAIL), seat(CY, didOf(CY))]);
    const two = await check([guest(ADA, 'ada@example.test', ruleOf(both), 'Ada'), guest(BEN, BEN_MAIL, ruleOf(both)), dee], [both], { serverKeys });
    expect(brief(two)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
    expect(two.groups![0]).toMatchObject({ status: 'valid', met: true, signed: [ADA, BEN] });
  });

  it('does not count a member the sender vouched for: BKey\'s record of such a signing names no group', async () => {
    const embedded = { typ: 'bkey-docsign-embedded+jws', method: 'embedded_sender_vouched', vouchedBy: 'Acme Lending' };
    // Even with the rule written into the record: only an email-link record is read for a group.
    for (const quorum of [undefined, ruleOf(mixed)]) {
      const result = await check([signs(ADA, mixed), guest(BEN, BEN_MAIL, quorum, 'Ben', embedded), dee], [mixed], { serverKeys });
      expect(brief(result)).toEqual(['invalid', 'quorum_mismatch', ['valid:-', 'invalid:quorum_mismatch', 'valid:-']]);
      expect(result.signers[1]!.detail).toContain("the sender's own product");
      expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'quorum_mismatch', signed: [ADA], notCounted: [BEN] });
    }
    // Outside any group such a signer is what they always were.
    const plain = await check([ada, ben, guest(DEE, 'dee@example.test', undefined, 'Dee', embedded)], all.groups, { serverKeys });
    expect(brief(plain)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
  });

  describe('a seat named by address, signed in the app with an account', () => {
    it('is not counted: the file cannot show the account is that address\'s. Unverifiable when the threshold needs them', async () => {
      // Honest or not, the file looks the same: Ben's seat is an address, and a DID signed for it.
      const result = await check([signs(ADA, mixed), signs(BEN, mixed), dee], [mixed], { serverKeys });
      expect(brief(result)).toEqual(['unverifiable', 'group_seat_unconfirmed', ['valid:-', 'valid:-', 'valid:-']]);
      expect(result.groups![0]).toMatchObject({
        status: 'unverifiable',
        reason: 'group_seat_unconfirmed',
        met: false,
        signed: [ADA],
        notCounted: [BEN],
        seatUnconfirmed: [BEN],
      });
      expect(result.groups![0]!.summary).toBe(`2 of 3 required; 1 signed (${ada.signerDid}); not reached`);
      expect(result.notChecked.map((c) => c.code)).toContain('group_seat_address');
      const lines = formatResult(result);
      expect(lines[0]).toBe('This PDF: UNVERIFIABLE (group_seat_unconfirmed)');
      expect(lines).toContain(
        `     Signed, not counted: ${ben.signerDid}. Their seat is named by an email address and they signed with an account; the file cannot show the account is that address's.`,
      );
    });

    it('does not refuse a group that reaches its threshold without them, and still says so', async () => {
      const result = await check([signs(ADA, mixed), signs(BEN, mixed), signs(CY, mixed), dee], [{ ...mixed, signed: [ADA, BEN, CY], notSigned: [] }]);
      expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-', 'valid:-']]);
      expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: [ADA, CY], notCounted: [BEN], seatUnconfirmed: [BEN] });
      expect(result.notChecked.map((c) => c.code)).toContain('group_seat_address');
      // Naming Ben's DID as expected does not make his signature count: the group did not count it.
      const named = await check([signs(ADA, mixed), signs(BEN, mixed), signs(CY, mixed), dee], [{ ...mixed, signed: [ADA, BEN, CY], notSigned: [] }], {
        expectedSigners: [ADA, BEN, CY, DEE].map(didOf),
      });
      expect(brief(named)).toEqual(['unverifiable', 'expected_signer_missing', ['valid:-', 'valid:-', 'valid:-', 'valid:-']]);
      expect(named.detail).toContain(didOf(BEN));
    });

    it('is the same for a stranger with a key, and an unsigned record beside the signature changes nothing', async () => {
      const mallory = ed25519Key();
      const taken = signerEntry({ documentHash, signerId: BEN, key: mallory, quorum: ruleOf(mixed) });
      const forgedRecord = `${b64({ alg: 'RS256', typ: 'bkey-docsign-guest+jws' })}.${b64({ signerId: BEN, method: 'email_link', signerEmailSha256: sha256(BEN_MAIL), quorum: ruleOf(mixed) })}.bm90IGEgc2lnbmF0dXJl`;
      for (const entry of [taken, { ...taken, attestationJws: forgedRecord }]) {
        const result = await check([signs(ADA, mixed), entry, dee], [mixed], { serverKeys });
        expect(brief(result)).toEqual(['unverifiable', 'group_seat_unconfirmed', ['valid:-', 'valid:-', 'valid:-']]);
        expect(result.groups![0]).toMatchObject({ signed: [ADA], seatUnconfirmed: [BEN] });
      }
    });

    it('says nothing of it when every seat could be confirmed', async () => {
      const result = await check(signed, all.groups);
      expect(result.notChecked.map((c) => c.code)).not.toContain('group_seat_address');
    });
  });
});

describe('a forger with their own key', () => {
  const mallory = ed25519Key();
  const malloryDid = `did:bkey:${mallory.publicKeyMultibase}`;

  it('cannot take a seat while the members stay as the members signed them: the seat names another DID', async () => {
    // Mallory signs the group's own public rule, hash and all, for Ben's seat.
    const taken = signerEntry({ documentHash, signerId: BEN, key: mallory, quorum: QUORUM });
    const result = await check([ada, taken, dee], all.groups);
    expect(brief(result)).toEqual(['invalid', 'group_seat_mismatch', ['valid:-', 'invalid:group_seat_mismatch', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_seat_mismatch', met: false, signed: [ADA], notCounted: [BEN] });
    expect(formatResult(result)[0]).toBe('This PDF: INVALID (group_seat_mismatch)');
    // Nor a seat nobody signed for, even with the threshold met without her.
    const third = signerEntry({ documentHash, signerId: CY, key: mallory, quorum: QUORUM });
    const extra = await check([ada, ben, third], [{ ...board(), signed: [ADA, BEN, CY], notSigned: [] }]);
    expect(brief(extra)).toEqual(['invalid', 'group_seat_mismatch', ['valid:-', 'valid:-', 'invalid:group_seat_mismatch']]);
    // One member out of place refuses the group, whether or not it is reached without them.
    expect(extra.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_seat_mismatch', met: true, signed: [ADA, BEN] });
  });

  it('cannot take a seat by rewriting the members: the real members signed another list', async () => {
    const rewritten = boardOf([seat(ADA, didOf(ADA)), seat(BEN, malloryDid), seat(CY, didOf(CY))]);
    const taken = signerEntry({ documentHash, signerId: BEN, key: mallory, quorum: ruleOf(rewritten) });
    const result = await check([ada, taken, dee], [rewritten]);
    // Her own signature names the rewritten list and is in the seat it names for her. Ada's does not.
    expect(brief(result)).toEqual(['invalid', 'quorum_mismatch', ['invalid:quorum_mismatch', 'valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'quorum_mismatch', met: false, signed: [BEN], notCounted: [ADA] });
  });

  it('cannot lower a threshold the honest members signed, with the members kept or rewritten', async () => {
    const lower = { ...QUORUM, threshold: 1 };
    const kept = await check([ada, signerEntry({ documentHash, signerId: BEN, key: mallory, quorum: lower }), dee], [{ ...board(), threshold: 1 }]);
    expect(kept.status).toBe('invalid');
    expect(kept.signers.map((s) => s.reason)).toEqual(['quorum_mismatch', 'group_seat_mismatch', undefined]);
    const rewritten = boardOf([seat(ADA, didOf(ADA)), seat(BEN, malloryDid), seat(CY, didOf(CY))], { threshold: 1 });
    const own = signerEntry({ documentHash, signerId: BEN, key: mallory, quorum: ruleOf(rewritten) });
    const result = await check([ada, own, dee], [rewritten]);
    expect(result.status).toBe('invalid');
    expect(result.signers.map((s) => s.reason)).toEqual(['quorum_mismatch', undefined, undefined]);
    expect(result.groups![0]).toMatchObject({ status: 'invalid', reason: 'quorum_mismatch' });
  });
});

describe('one signer cannot be two members', () => {
  /** A seat signed by `key` as `did`, under `group`'s rule: what someone who wrote the group's members can do. */
  const sit = (signerId: string, group: Group, key: ReturnType<typeof ed25519Key>, did?: string) =>
    signerEntry({ documentHash, signerId, key, did, quorum: ruleOf(group) });
  const didFor = (key: ReturnType<typeof ed25519Key>) => `did:bkey:${key.publicKeyMultibase}`;
  /** The same seat signed again by the same key over a payload that differs, so the two entries are not copies. */
  const again = (entry: Entry, key: ReturnType<typeof ed25519Key>, name: string) =>
    resign(entry, key, (payload) => {
      payload.signerName = name;
    });

  it('is invalid when one key signs for two seats: 2 of 3 is not met by one signer alone', async () => {
    // No honest member signed. Mallory has one key, writes a list of members
    // that names her DID for two seats, signs both and lists both as signed.
    const mallory = ed25519Key();
    const group = boardOf([seat(ADA, didFor(mallory)), seat(BEN, didFor(mallory)), seat(CY, didOf(CY))]);
    const first = sit(ADA, group, mallory);
    const second = again(sit(BEN, group, mallory), mallory, 'Ben');
    expect(second.signedMessage).not.toBe(first.signedMessage);
    const result = await check([first, second], [group]);
    // Each entry is a sound signature in itself, under the rule and in the seat the list names.
    expect(brief(result)).toEqual(['invalid', 'group_member_duplicate', ['valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({
      status: 'invalid',
      reason: 'group_member_duplicate',
      met: false,
      signed: [ADA],
      notCounted: [BEN],
    });
    expect(result.groups![0]!.summary).toBe(`2 of 3 required; 1 signed (${first.signerDid}); not reached`);
    expect(formatResult(result)[0]).toBe('This PDF: INVALID (group_member_duplicate)');
  });

  it('is invalid even when the threshold is met without the second seat', async () => {
    const key = ed25519Key();
    const group = boardOf([seat(ADA, didOf(ADA)), seat(BEN, didFor(key)), seat(CY, didFor(key))], { signed: [ADA, BEN, CY], notSigned: [] });
    const one = sit(BEN, group, key);
    const two = again(sit(CY, group, key), key, 'Cy');
    const result = await check([sit(ADA, group, keys[ADA]!), one, two, dee], [group]);
    expect(result.status).toBe('invalid');
    expect(result.groups![0]).toMatchObject({ reason: 'group_member_duplicate', met: true, signed: [ADA, BEN], notCounted: [CY] });
  });

  it('knows one key under two DIDs, and one DID under two keys', async () => {
    const key = ed25519Key();
    const other = ed25519Key();
    // A second DID whose document lists the same key.
    const alias = 'did:bkey:zAlias';
    const twoDids = boardOf([seat(ADA, didFor(key)), seat(BEN, alias), seat(CY, didOf(CY))]);
    const aliased = again(sit(BEN, twoDids, key, alias), key, 'Ben');
    const resolveDid = async (did: string) => ({
      id: did,
      verificationMethod: [
        { id: `${did}#key-0`, publicKeyMultibase: key.publicKeyMultibase },
        { id: `${did}#key-0`, publicKeyMultibase: other.publicKeyMultibase },
      ],
      assertionMethod: [`${did}#key-0`],
    });
    const sameKey = await check([sit(ADA, twoDids, key), aliased], [twoDids], { resolveDid });
    expect(sameKey.signers.map((s) => [s.status, s.keyBinding])).toEqual([['valid', 'self_certifying'], ['valid', 'resolved']]);
    expect(sameKey.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_member_duplicate', signed: [ADA] });
    // The same DID again, named for a second seat, signing with another key its document lists.
    const oneDid = boardOf([seat(ADA, didFor(key)), seat(BEN, didFor(key)), seat(CY, didOf(CY))]);
    const rekeyed = again(sit(BEN, oneDid, other, didFor(key)), other, 'Ben');
    const sameDid = await check([sit(ADA, oneDid, key), rekeyed], [oneDid], { resolveDid });
    expect(sameDid.signers.map((s) => s.status)).toEqual(['valid', 'valid']);
    expect(sameDid.groups![0]).toMatchObject({ status: 'invalid', reason: 'group_member_duplicate', signed: [ADA] });
  });

  it('still refuses the same id twice, and a signer who is no member', async () => {
    const sameId = await check(signed, [{ ...board(), signed: [ADA, ADA], notSigned: [] }]);
    expect([sameId.status, sameId.reason]).toEqual(['invalid', 'group_member_duplicate']);
    // Dee is no member: listed as one who signed, the account is not of the group's members.
    const outsider = await check([ada, dee], [{ ...board(), signed: [ADA, DEE] }]);
    expect([outsider.status, outsider.reason, outsider.groups]).toEqual(['invalid', 'group_members_mismatch', undefined]);
  });

  it('does not hold a member to the key of a signer outside the group', async () => {
    // Dee, in no group, signs with the key Ben holds.
    const outside = again(signerEntry({ documentHash, signerId: DEE, key: keys[BEN] }), keys[BEN]!, 'Dee');
    const result = await check([ada, ben, outside], all.groups);
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true });
  });

  it('says what the count does not show', async () => {
    const result = await check(signed, all.groups);
    expect(result.notChecked.map((c) => c.code)).toContain('group_member_identity');
  });
});

describe('what the file cannot show about a group', () => {
  it('cannot tell a group whose every counted signature was forged together, with one list they all name', async () => {
    // Nobody the sender chose signed. Two keys made by whoever holds the PDF,
    // a list of members naming them, and both signatures over that list.
    const [one, two] = [ed25519Key(), ed25519Key()];
    const did = (key: ReturnType<typeof ed25519Key>) => `did:bkey:${key.publicKeyMultibase}`;
    const invented = boardOf([seat(ADA, did(one)), seat(BEN, did(two)), seat(CY, didOf(CY))]);
    const first = signerEntry({ documentHash, signerId: ADA, key: one, quorum: ruleOf(invented) });
    const second = signerEntry({ documentHash, signerId: BEN, key: two, quorum: ruleOf(invented) });
    const result = await check([first, second], [invented]);
    // Pinned, not endorsed: nothing in the file tells this from an honest proof.
    expect(brief(result)).toEqual(['valid', undefined, ['valid:-', 'valid:-']]);
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: [ADA, BEN] });
    const note = result.notChecked.find((c) => c.code === 'group_member_identity');
    expect(note?.text).toMatch(/^That the members of a signer group are the people the sender chose, and that they are different people\./);
    expect(note?.text).toContain('if every counted signature was made by one forger');
    expect(formatResult(result).join('\n')).toContain('  - That the members of a signer group are the people the sender chose');
    // The DIDs counted are in the group's line for the reader to compare.
    expect(result.groups![0]!.summary).toContain(first.signerDid);
  });

  it('no longer says membership was not checked, and still says the names and outcomes of those who did not sign are unsigned', async () => {
    const result = await check(signed, all.groups);
    const text = result.notChecked.map((c) => c.text).join('\n');
    expect(text).not.toContain('was a member of it');
    expect(text).not.toContain('names a member only by a row id');
    expect(result.notChecked.find((c) => c.code === 'group_members')?.text).toContain("their names and why they did not sign (not needed, declined, did not sign) are the proof's word");
  });
});

describe('what a member signed about the group, beyond what this package knows', () => {
  it('is unverifiable, never counted: an unknown member of the signed rule could change the rule', async () => {
    const weighted = { ...QUORUM, weight: 2 };
    const heavy = signerEntry({ documentHash, signerId: BEN, key: keys[BEN], quorum: weighted });
    const result = await check([ada, heavy, dee], all.groups);
    expect(brief(result)).toEqual(['unverifiable', 'groups_unsupported', ['valid:-', 'unverifiable:groups_unsupported', 'valid:-']]);
    expect(result.signers[1]).toMatchObject({ groupId: GROUP, keyBinding: null, fields: [] });
    expect(result.groups![0]).toMatchObject({
      status: 'unverifiable',
      reason: 'group_threshold_unconfirmed',
      met: false,
      signed: [ADA],
      notCounted: [BEN],
    });
  });

  it('does not let an unknown member pass a seat even when the threshold is met without it', async () => {
    const vetoed = signerEntry({ documentHash, signerId: CY, key: keys[CY], quorum: { ...QUORUM, veto: true } });
    const result = await check([ada, ben, vetoed, dee], [{ ...board(), signed: [ADA, BEN, CY], notSigned: [] }]);
    expect(result.status).toBe('unverifiable');
    expect(result.groups![0]).toMatchObject({ status: 'valid', met: true, signed: [ADA, BEN], notCounted: [CY] });
  });

  it('is still a mismatch, not unknown, when a member it does know disagrees', async () => {
    const both = signerEntry({ documentHash, signerId: BEN, key: keys[BEN], quorum: { ...QUORUM, threshold: 1, weight: 2 } });
    const result = await check([ada, both, dee], all.groups);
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
