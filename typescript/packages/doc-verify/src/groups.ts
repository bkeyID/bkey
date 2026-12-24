// copyright © 2026 bkey inc. all rights reserved.

/**
 * Signer groups: "any M of these N must sign".
 *
 * A proof of a document that had a group carries a top-level `groups` list
 * (bkey-id-backend docs/specs/doc-signing-quorum-v1.md, "The proof"). The list
 * itself is not signed. What is signed is `payload.quorum` in the request of
 * each member who signed with their own key: the group's id, name, threshold
 * and size. So nothing the list says about a group is taken on its word:
 *
 * - who signed is counted again, from the signer entries that check;
 * - the threshold and size are compared with what each such member signed;
 * - a list that contradicts itself or the signer entries is refused.
 */

import { base64Bytes, toHex, utf8Text } from './bytes.js';
import { signerLabel } from './format.js';
import { decodeSigningKey } from './keys.js';
import type { Finding, GroupOutcome, GroupResult, ReasonCode, SignerResult, Status } from './types.js';

type Json = Record<string, unknown>;

/** More groups, or a larger group, than this package reads in one proof. */
const MAX_GROUPS = 100;
const MAX_GROUP_SIZE = 1000;

const GROUP_MEMBERS = ['groupId', 'name', 'threshold', 'size', 'met', 'signed', 'notSigned'];
const NOT_SIGNED_MEMBERS = ['signerId', 'name', 'outcome'];
const OUTCOMES: readonly string[] = ['not_needed', 'declined', 'did_not_sign'] satisfies GroupOutcome[];

const record = (value: unknown): Json | null =>
  typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Json) : null;
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 1;

/** One group as the proof states it, once it is known to be well formed. */
export interface StatedGroup {
  groupId: string;
  name: string;
  threshold: number;
  size: number;
  /** The proof's own word. Never relied on for a pass. */
  met: boolean;
  signed: string[];
  notSigned: { signerId: string; name: string | null; outcome: GroupOutcome }[];
}

export type GroupsRead =
  | { ok: true; groups: StatedGroup[] }
  | { ok: false; status: Status; reason: ReasonCode; detail: string };

/**
 * Read the proof's `groups` and refuse a list that cannot be an honest
 * account. `signerIds` are the `signerId`s of the proof's `signers` entries.
 *
 * `invalid`: the list contradicts itself or the signers. `unverifiable`: it
 * says something this version does not know, which could change what the
 * rest means.
 */
export function readGroups(raw: unknown, signerIds: ReadonlySet<string>): GroupsRead {
  const refuse = (status: Status, reason: ReasonCode, detail: string): GroupsRead => ({
    ok: false,
    status,
    reason,
    detail,
  });
  const malformed = (detail: string) => refuse('invalid', 'groups_malformed', detail);
  // The server leaves `groups` out when there is none: an empty list was not
  // written by it.
  if (!Array.isArray(raw) || raw.length === 0) {
    return malformed('The proof has a "groups" member that is not a list of signer groups.');
  }
  if (raw.length > MAX_GROUPS) {
    return refuse('unverifiable', 'proof_limits_exceeded', `The proof lists more than ${MAX_GROUPS} signer groups.`);
  }
  const groups: StatedGroup[] = [];
  const groupIds = new Set<string>();
  // One person is in one group once: every member id, signed or not, in
  // every group, goes through here.
  const members = new Set<string>();
  for (const item of raw as unknown[]) {
    const group = record(item);
    if (!group) return malformed('A signer group in the proof is not an object.');
    if (Object.keys(group).some((key) => !GROUP_MEMBERS.includes(key))) {
      return refuse(
        'unverifiable',
        'groups_unsupported',
        'A signer group in the proof says something this package does not know, which could change what the group means.',
      );
    }
    const { groupId, name, threshold, size, met, signed, notSigned } = group;
    if (
      typeof groupId !== 'string' ||
      groupId === '' ||
      typeof name !== 'string' ||
      !count(threshold) ||
      !count(size) ||
      threshold > size ||
      typeof met !== 'boolean' ||
      !Array.isArray(signed) ||
      !Array.isArray(notSigned) ||
      !signed.every((id) => typeof id === 'string' && id !== '')
    ) {
      return malformed('A signer group in the proof does not state an id, a name, a threshold within its size, and who signed and who did not.');
    }
    if (size > MAX_GROUP_SIZE) {
      return refuse('unverifiable', 'proof_limits_exceeded', `A signer group in the proof has more than ${MAX_GROUP_SIZE} members.`);
    }
    if (groupIds.has(groupId)) {
      return refuse('invalid', 'group_member_duplicate', 'Two signer groups in the proof have the same id.');
    }
    groupIds.add(groupId);
    // A group cannot list more people than it has.
    if (signed.length + notSigned.length > size) {
      return refuse('invalid', 'group_size_mismatch', 'A signer group in the proof lists more members than it says it has.');
    }
    const absent: StatedGroup['notSigned'] = [];
    for (const item of notSigned as unknown[]) {
      const member = record(item);
      if (!member) return malformed('A member a signer group lists as not having signed is not an object.');
      if (Object.keys(member).some((key) => !NOT_SIGNED_MEMBERS.includes(key))) {
        return refuse(
          'unverifiable',
          'groups_unsupported',
          'A signer group in the proof says something about a member that this package does not know.',
        );
      }
      const { signerId, name: memberName, outcome } = member;
      if (
        typeof signerId !== 'string' ||
        signerId === '' ||
        !(memberName === null || typeof memberName === 'string') ||
        typeof outcome !== 'string'
      ) {
        return malformed('A member a signer group lists as not having signed has no id, name or outcome.');
      }
      if (!OUTCOMES.includes(outcome)) {
        return refuse(
          'unverifiable',
          'groups_unsupported',
          'A signer group in the proof gives a reason for a member not signing that this package does not know.',
        );
      }
      absent.push({ signerId, name: memberName, outcome: outcome as GroupOutcome });
    }
    for (const id of [...(signed as string[]), ...absent.map((member) => member.signerId)]) {
      if (members.has(id)) {
        return refuse(
          'invalid',
          'group_member_duplicate',
          'The proof lists one member of a signer group twice: in two groups, twice in one, or as both signed and not signed.',
        );
      }
      members.add(id);
    }
    for (const id of signed as string[]) {
      if (!signerIds.has(id)) {
        return refuse(
          'invalid',
          'group_member_unknown',
          'A signer group in the proof counts as signed a member whose signature is not in the proof.',
        );
      }
    }
    // Somebody whose signature was not needed, who declined or who did not
    // sign is never a signer of the document.
    for (const member of absent) {
      if (signerIds.has(member.signerId)) {
        return refuse(
          'invalid',
          'group_non_signer_signed',
          'The proof lists one person both as a signer and as a group member who did not sign.',
        );
      }
    }
    groups.push({ groupId, name, threshold, size, met, signed: signed as string[], notSigned: absent });
  }
  return { ok: true, groups };
}

/** An entry signed with the signer's own key: the only kind whose request names a group. */
const signedWithOwnKey = (entry: Json) => entry.assurance === 'device_key' || entry.assurance === undefined;

/** What a member's signed request says of their group: these members and no others. */
const QUORUM_MEMBERS = ['groupId', 'groupName', 'threshold', 'size'];

const UNKNOWN_RULE: Finding = {
  status: 'unverifiable',
  reason: 'groups_unsupported',
  detail:
    'What this signer signed about their signer group says something this package does not know, which could change the rule they signed under. They are not counted.',
};

const MISMATCH: Finding = {
  status: 'invalid',
  reason: 'quorum_mismatch',
  detail:
    "What this signer signed about their signer group is not what the proof says of the group: another group, threshold, size or name, or a group on one side and none on the other.",
};

/**
 * Tie each signer to the group they signed under, both ways round. A signer
 * whose signed request names a group must be counted in exactly that group,
 * as stated; a signer with their own key whom a group counts must have signed
 * a request that names it. With no `groups` in the proof, `groups` is empty
 * here, and a request that names a group is a mismatch: the list was removed.
 *
 * Returns the signers, with every signer this fails marked `invalid`
 * (`quorum_mismatch`) unless they were `invalid` already, and a signer whose
 * signed rule matches but carries a member this package does not know marked
 * `unverifiable` (`groups_unsupported`): never counted, never a pass.
 */
export function bindSignersToGroups(
  groups: readonly StatedGroup[],
  entries: readonly Json[],
  signers: readonly SignerResult[],
): SignerResult[] {
  const groupOf = new Map<string, StatedGroup>();
  for (const group of groups) for (const id of group.signed) groupOf.set(id, group);
  return signers.map((signer, index) => {
    const entry = entries[index]!;
    const group = groupOf.get(signer.signerId);
    const withGroup: SignerResult = group ? { ...signer, groupId: group.groupId } : signer;
    if (signer.status === 'invalid' || !signedWithOwnKey(entry)) return withGroup;
    const signedRule = record(entry.payload)?.quorum;
    if (signedRule === undefined && !group) return withGroup;
    const rule = record(signedRule);
    const holds =
      rule !== null &&
      group !== undefined &&
      rule.groupId === group.groupId &&
      rule.groupName === group.name &&
      rule.threshold === group.threshold &&
      rule.size === group.size;
    if (!holds) return { ...withGroup, ...MISMATCH, keyBinding: null, fields: [] };
    // The same hazard as an unknown member of a group in the proof, on the
    // signed side: a later server could add a weight or a veto here, the
    // four members above would still match, and the seat would be counted
    // under a rule this package does not know.
    if (Object.keys(rule).some((key) => !QUORUM_MEMBERS.includes(key))) {
      return { ...withGroup, ...UNKNOWN_RULE, keyBinding: null, fields: [] };
    }
    return withGroup;
  });
}

/**
 * What makes a member who signed one person and not another, as far as the
 * proof can say. Two members who share any of these are one signer listed
 * twice, whatever their `signerId`s:
 *
 * - a member with a key: their DID, and the key itself (its bytes, not its
 *   spelling). One key signing two requests under two ids is one signer.
 * - a member with no key (an email link, or a link from the sender): the
 *   address in BKey's signed record of the signing, by its hash
 *   (`signerEmailSha256`). That record is signed by BKey for one signer row,
 *   so the row id and this hash are all that tell two such members apart.
 *
 * Null when the entry gives nothing to tell them apart by: such a member is
 * not counted. Called only for an entry whose own checks passed.
 */
function identitiesOf(entry: Json): string[] | null {
  if (signedWithOwnKey(entry)) {
    const key = typeof entry.publicKeyMultibase === 'string' ? decodeSigningKey(entry.publicKeyMultibase) : null;
    if (typeof entry.signerDid !== 'string' || !key) return null;
    return [`did:${entry.signerDid}`, `key:${key.type}:${toHex(key.raw)}`];
  }
  const body = typeof entry.attestationJws === 'string' ? entry.attestationJws.split('.')[1] : undefined;
  const bytes = body !== undefined && /^[A-Za-z0-9_-]+$/.test(body) ? base64Bytes(body) : null;
  const text = bytes ? utf8Text(bytes) : null;
  if (text === null) return null;
  let mailbox: unknown;
  try {
    mailbox = record(JSON.parse(text))?.signerEmailSha256;
  } catch {
    return null;
  }
  return typeof mailbox === 'string' && mailbox !== '' ? [`mailbox:${mailbox.toLowerCase()}`] : null;
}

/** "A", "A and B", "A, B and C". */
function listOf(names: string[]): string {
  if (names.length <= 1) return names[0] ?? '';
  return `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
}

/**
 * The one line for a group, in the words of the server's public check
 * (`quorumSummary`): "2 of 3 required; 2 signed (A and B)", and
 * "…; not reached" when fewer than the threshold were counted.
 */
export function groupSummary(threshold: number, size: number, signedNames: string[]): string {
  const signed = signedNames.length;
  const who = signed > 0 ? ` (${listOf(signedNames)})` : '';
  const facts = `${threshold} of ${size} required; ${signed} signed${who}`;
  return signed >= threshold ? facts : `${facts}; not reached`;
}

/**
 * Each group's outcome, counted from the signers as they were checked (after
 * `bindSignersToGroups`). `entries` are the proof's signer entries, in the
 * order of `signers`.
 *
 * What is counted is distinct members, not entries: a member counts only when
 * their own result is `valid` and no member counted before them in the group
 * is the same signer (`identitiesOf`). A group in which one signer stands as
 * two members is `invalid` whatever else it holds. The proof's `met` cannot
 * make a group pass; a proof that itself says a group fell short is refused,
 * since no document completes that way.
 */
export function settleGroups(
  groups: readonly StatedGroup[],
  signers: readonly SignerResult[],
  entries: readonly Json[],
): GroupResult[] {
  const byId = new Map(signers.map((signer, index) => [signer.signerId, { signer, entry: entries[index]! }]));
  return groups.map((group) => {
    const listed = group.signed.map((id) => byId.get(id)!);
    const counted: SignerResult[] = [];
    const seen = new Set<string>();
    let sameSignerTwice = false;
    let indistinct = false;
    for (const { signer, entry } of listed) {
      if (signer.status !== 'valid') continue;
      const identities = identitiesOf(entry);
      if (identities === null) {
        indistinct = true;
        continue;
      }
      if (identities.some((identity) => seen.has(identity))) {
        sameSignerTwice = true;
        continue;
      }
      for (const identity of identities) seen.add(identity);
      counted.push(signer);
    }
    const unconfirmed = listed.filter(({ signer }) => signer.status === 'unverifiable');
    const met = counted.length >= group.threshold;
    let finding: Finding;
    if (sameSignerTwice || indistinct) {
      finding = {
        status: 'invalid',
        reason: 'group_member_duplicate',
        detail: sameSignerTwice
          ? 'One signer is listed in this group as more than one member: the same DID, the same key, or the same address signed under two ids. Each member counts once.'
          : 'A member of this group gives nothing to tell them apart from another member by, so they cannot be counted as one.',
      };
    } else if (met && group.met) {
      finding = { status: 'valid' };
    } else if (met) {
      finding = {
        status: 'invalid',
        reason: 'group_threshold_not_met',
        detail: 'The proof itself says this group did not reach its threshold. A completed document never has such a group.',
      };
    } else if (counted.length + unconfirmed.length >= group.threshold) {
      finding = {
        status: 'unverifiable',
        reason: 'group_threshold_unconfirmed',
        detail: `Only ${counted.length} of this group's signatures could be checked; ${group.threshold} are required. The others could not be checked either way.`,
      };
    } else {
      finding = {
        status: 'invalid',
        reason: 'group_threshold_not_met',
        detail: `${group.threshold} of this group's ${group.size} members had to sign; ${counted.length} ${counted.length === 1 ? 'signature checks' : 'signatures check'}.`,
      };
    }
    return {
      ...finding,
      groupId: group.groupId,
      name: group.name,
      threshold: group.threshold,
      size: group.size,
      met,
      signed: counted.map((signer) => signer.signerId),
      notCounted: listed.filter(({ signer }) => !counted.includes(signer)).map(({ signer }) => signer.signerId),
      notSigned: group.notSigned,
      summary: groupSummary(group.threshold, group.size, counted.map(signerLabel)),
    };
  });
}
