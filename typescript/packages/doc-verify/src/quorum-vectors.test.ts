// copyright © 2026 bkey inc. all rights reserved.
//
// The BKey server's own vectors for signer groups: whole proofs with real
// Ed25519 signatures by test keys, two that must be accepted and thirteen
// that must not be taken as met (test/fixtures/doc-signing-quorum-cases.json,
// a byte copy; SOURCE.json says where from, and fixtures.test.ts checks it).
//
// Each proof goes through `verifyProof` as it stands in the file. Whether a
// group is accepted is the file's word (`expect.accept`), not this test's:
// a vector passes only if the production code accepts or refuses it. What
// this test adds is why each refused one is refused, so that a vector is not
// refused for a reason beside the point.

import { describe, expect, it } from 'vitest';
import { fixtureJson } from '../test/support.js';
import { membersHashOf } from './groups.js';
import type { VerifyResult } from './types.js';
import { verifyProof } from './verify.js';

type Json = Record<string, unknown>;
interface Case {
  name: string;
  description: string;
  proof: Json & { groups: Json[] };
  expect: {
    membersWellFormed: boolean;
    validSigners: string[];
    counted: number;
    met: boolean;
    everyMemberOnce: boolean;
    ruleMismatch: string[];
    seatMismatch: string[];
    unknownSigned: string[];
    accept: boolean;
  };
}
interface Vectors {
  group: { id: string; name: string; threshold: number; size: number };
  membersHash: { algorithm: string; text: string; value: string };
  emailLinkRecord: Json;
  cases: Case[];
}
const vectors = fixtureJson<Vectors>('doc-signing-quorum-cases.json');

/**
 * Why this package refuses each vector the server refuses: the overall
 * status and reason, and the group's when the proof was read far enough to
 * report one. A vector not named here fails the test below.
 */
const REFUSED: Record<string, { overall: [string, string]; group?: [string, string] }> = {
  negative_signature_altered: { overall: ['invalid', 'bad_signature'], group: ['invalid', 'group_threshold_not_met'] },
  negative_signed_under_another_rule: { overall: ['invalid', 'quorum_mismatch'], group: ['invalid', 'quorum_mismatch'] },
  negative_member_left_out: { overall: ['invalid', 'group_size_mismatch'] },
  negative_member_listed_twice: { overall: ['invalid', 'group_member_duplicate'] },
  negative_signed_id_with_no_signature: { overall: ['invalid', 'group_member_unknown'] },
  negative_forged_seat_members_rewritten: { overall: ['invalid', 'quorum_mismatch'], group: ['invalid', 'quorum_mismatch'] },
  negative_forged_seat_members_kept: { overall: ['invalid', 'group_seat_mismatch'], group: ['invalid', 'group_seat_mismatch'] },
  // The one vector that is not `invalid` here. A seat named by address,
  // signed with an account: the signature is real, and the file can neither
  // show nor rule out that the account is that address's. Not counted, and
  // never a pass.
  negative_unsigned_record_claims_a_seat: {
    overall: ['unverifiable', 'group_seat_unconfirmed'],
    group: ['unverifiable', 'group_seat_unconfirmed'],
  },
  negative_members_two_lines_in_one: { overall: ['invalid', 'group_members_malformed'] },
  negative_members_out_of_order: { overall: ['invalid', 'group_members_malformed'] },
  negative_members_one_twice: { overall: ['invalid', 'group_members_malformed'] },
  negative_members_stray_space: { overall: ['invalid', 'group_members_malformed'] },
  negative_one_signature_of_two: { overall: ['invalid', 'group_threshold_not_met'], group: ['invalid', 'group_threshold_not_met'] },
};

/** No original is supplied: the vectors name a document hash no file has. So the document is never what decides. */
const run = (proof: Json): Promise<VerifyResult> => verifyProof(proof, {});
const validSigners = (result: VerifyResult) => result.signers.filter((s) => s.status === 'valid').map((s) => s.signerId);

describe("the server's vectors for signer groups", () => {
  const accepted = vectors.cases.filter((c) => c.expect.accept);
  const refused = vectors.cases.filter((c) => !c.expect.accept);

  it('holds the vectors this test was written for: 2 accepted, 13 refused', () => {
    expect(accepted.map((c) => c.name)).toEqual(['met_exactly', 'met_with_an_extra']);
    expect(refused.map((c) => c.name).sort()).toEqual(Object.keys(REFUSED).sort());
  });

  it("makes the worked members hash from the vector's own text and members", async () => {
    const members = accepted[0]!.proof.groups[0]!.members as { signerId: string; kind: 'did' | 'email'; value: string }[];
    expect(membersHashOf(vectors.group.id, members)).toBe(vectors.membersHash.value);
    // The text is the server's; the digest of it is made here.
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(vectors.membersHash.text));
    expect(`sha256:${Buffer.from(digest).toString('hex')}`).toBe(vectors.membersHash.value);
  });

  for (const vector of accepted) {
    it(`accepts ${vector.name}: ${vector.description}`, async () => {
      const result = await run(vector.proof);
      // Nothing but the missing original stands between this proof and "valid".
      expect([result.status, result.reason]).toEqual(['unverifiable', 'original_not_supplied']);
      expect(result.signers.map((s) => [s.signerId, s.status])).toEqual(
        vector.expect.validSigners.map((id) => [id, 'valid']),
      );
      expect(result.groups).toHaveLength(1);
      const group = result.groups![0]!;
      expect(group).toMatchObject({ status: 'valid', met: true, notCounted: [], seatUnconfirmed: [] });
      expect(group.signed).toHaveLength(vector.expect.counted);
      expect(group.membersHash).toBe(vectors.membersHash.value);
    });
  }

  for (const vector of refused) {
    it(`refuses ${vector.name}: ${vector.description}`, async () => {
      const result = await run(vector.proof);
      const why = REFUSED[vector.name]!;
      // The class first: never valid, and no group in it valid.
      expect(result.status).not.toBe('valid');
      expect((result.groups ?? []).filter((group) => group.status === 'valid')).toEqual([]);
      expect([result.status, result.reason]).toEqual(why.overall);
      if (!why.group) {
        // Refused whole, before any signer is reported.
        expect(result.groups).toBeUndefined();
        expect(result.signers).toEqual([]);
        return;
      }
      const group = result.groups![0]!;
      expect([group.status, group.reason]).toEqual(why.group);
      // The server's own account of the vector, where this package reports the same thing.
      expect(validSigners(result).filter((id) => !group.notCounted.includes(id) || group.seatUnconfirmed.includes(id))).toEqual(
        vector.expect.validSigners.filter(
          (id) => !vector.expect.ruleMismatch.includes(id) && !vector.expect.seatMismatch.includes(id),
        ),
      );
      expect(group.signed).toHaveLength(vector.expect.counted);
      expect(group.met).toBe(vector.expect.met);
      const reasonOf = (id: string) => result.signers.find((s) => s.signerId === id)?.reason;
      expect(vector.expect.ruleMismatch.map(reasonOf)).toEqual(vector.expect.ruleMismatch.map(() => 'quorum_mismatch'));
      expect(vector.expect.seatMismatch.map(reasonOf)).toEqual(vector.expect.seatMismatch.map(() => 'group_seat_mismatch'));
    });
  }

  it('reads nothing from a record nobody signed: the seat it claims stays unconfirmed, with or without server keys', async () => {
    const vector = vectors.cases.find((c) => c.name === 'negative_unsigned_record_claims_a_seat')!;
    const result = await run(vector.proof);
    expect(result.groups![0]).toMatchObject({
      signed: ['55555551-5555-4555-8555-555555555555'],
      seatUnconfirmed: ['55555553-5555-4555-8555-555555555555'],
    });
    expect(result.notChecked.map((c) => c.code)).toContain('group_seat_address');
  });

  it('refuses every accepted vector once its members or their hash are taken out', async () => {
    for (const vector of accepted) {
      for (const drop of ['members', 'membersHash']) {
        const proof = structuredClone(vector.proof);
        delete proof.groups[0]![drop];
        const result = await run(proof);
        expect([vector.name, drop, result.status, result.reason]).toEqual([vector.name, drop, 'invalid', 'group_members_missing']);
      }
    }
  });
});
