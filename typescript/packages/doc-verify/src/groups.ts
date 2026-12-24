// copyright © 2026 bkey inc. all rights reserved.

/**
 * Signer groups: "any M of these N must sign".
 *
 * A proof of a document that had a group carries a top-level `groups` list
 * (bkey-id-backend docs/specs/doc-signing-quorum-v1.md, "The proof"). The list
 * itself is not signed. What is signed is the rule each member who signed
 * signed under: the group's id, name, threshold and size, and `membersHash`,
 * a hash of who the members are. A member with their own key signed it in
 * their request (`payload.quorum`); for a member who signed from an email
 * link it is in BKey's signed record of the signing (`quorum`). So nothing
 * the list says about a group is taken on its word:
 *
 * - `membersHash` is made again from `members`, and a list not written the
 *   one way the hash allows is refused before it is hashed;
 * - `signed` and `notSigned` must hold each of `members` exactly once;
 * - who signed is counted again, from the signer entries that check;
 * - a member counts only when the rule they signed is the group's, with the
 *   hash made here, and only in their own seat: the one `members` names
 *   their DID, or the address in BKey's record, for.
 *
 * The check is the server's own (`checkGroupProof` in its quorum.ts), made
 * here from the file alone.
 */

import { sha256Hex, toHex, utf8Bytes } from './bytes.js';
import { signerLabel } from './format.js';
import { decodeSigningKey } from './keys.js';
import type { Finding, GroupOutcome, GroupResult, ReasonCode, SignerResult, Status } from './types.js';

type Json = Record<string, unknown>;

/** More groups, or a larger group, than this package reads in one proof. */
const MAX_GROUPS = 100;
const MAX_GROUP_SIZE = 1000;

const GROUP_MEMBERS = ['groupId', 'name', 'threshold', 'size', 'met', 'signed', 'notSigned', 'members', 'membersHash'];
const NOT_SIGNED_MEMBERS = ['signerId', 'name', 'outcome'];
const SEAT_MEMBERS = ['signerId', 'kind', 'value'];

/** First line of the text `membersHash` is the hash of. Another form has another line. */
const MEMBERS_HASH_DOMAIN = 'bkey-docsign-quorum-members-v1';
/** The one algorithm `membersHash` is known in. The value names it. */
const MEMBERS_HASH_PREFIX = 'sha256:';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DID = /^did:[a-z0-9]+:[A-Za-z0-9._%:-]+$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * One member of a group as its membership names them: the signer row, and
 * who the row was made for. `did`: the member's DID. `email`: the SHA-256
 * (lowercase hex) of their address, trimmed and lowercased, which is the
 * `signerEmailSha256` of BKey's record of an email-link signing.
 */
export interface GroupSeat {
  signerId: string;
  kind: 'did' | 'email';
  value: string;
}

/**
 * Whether a list of members is written the one way the members hash allows,
 * so that no two lists make the same text: the group id and every signer id
 * a lowercase UUID, a `did` value a DID and an `email` value 64 lowercase
 * hex digits (so no field holds a space or a line break), and the members in
 * strictly ascending order of signer id (none twice, one order only).
 */
export function membersWellFormed(groupId: string, members: readonly GroupSeat[]): boolean {
  if (!UUID.test(groupId)) return false;
  let last = '';
  for (const member of members) {
    if (!UUID.test(member.signerId)) return false;
    if (member.kind === 'did' ? !DID.test(member.value) : member.kind !== 'email' || !SHA256_HEX.test(member.value)) {
      return false;
    }
    if (member.signerId <= last) return false;
    last = member.signerId;
  }
  return true;
}

/**
 * The hash every member of a group signs, naming who the members are:
 * `"sha256:"` and the lowercase hex SHA-256 of the UTF-8 text of these lines
 * joined with one line feed, none after the last: the domain line, the group
 * id, then `<signerId> <kind> <value>` for each member in the order given.
 * Null for a list that is not well formed: such a list is never hashed.
 */
export function membersHashOf(groupId: string, members: readonly GroupSeat[]): string | null {
  if (!membersWellFormed(groupId, members)) return null;
  const text = [
    MEMBERS_HASH_DOMAIN,
    groupId,
    ...members.map((member) => `${member.signerId} ${member.kind} ${member.value}`),
  ].join('\n');
  return `${MEMBERS_HASH_PREFIX}${sha256Hex(utf8Bytes(text))}`;
}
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
  /** Every member, in order of `signerId`: exactly the ids in `signed` and `notSigned`. */
  members: GroupSeat[];
  /** Made here from `members`, and equal to the one the proof states. */
  membersHash: string;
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
    const { groupId, name, threshold, size, met, signed, notSigned, members: seats, membersHash } = group;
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
    // A group that does not say who its members are is not read. No released
    // server wrote a group without them, so there is no older form to stay
    // compatible with, and reading one leniently would be the way around
    // every check below.
    if (seats === undefined || membersHash === undefined) {
      return refuse(
        'invalid',
        'group_members_missing',
        'A signer group in the proof does not say who its members are ("members" and "membersHash"). Without them nothing a member signed says who the others were, so the group is not read.',
      );
    }
    if (!Array.isArray(seats) || typeof membersHash !== 'string') {
      return malformed('A signer group in the proof does not state its members as a list and their hash as text.');
    }
    if (seats.length > MAX_GROUP_SIZE) {
      return refuse('unverifiable', 'proof_limits_exceeded', `A signer group in the proof names more than ${MAX_GROUP_SIZE} members.`);
    }
    if (!membersHash.startsWith(MEMBERS_HASH_PREFIX)) {
      return refuse(
        'unverifiable',
        'groups_unsupported',
        'A signer group in the proof names its members by a hash of a kind this package does not know.',
      );
    }
    const named: GroupSeat[] = [];
    for (const item of seats as unknown[]) {
      const seat = record(item);
      if (!seat) return malformed('A member a signer group names is not an object.');
      if (Object.keys(seat).some((key) => !SEAT_MEMBERS.includes(key))) {
        return refuse(
          'unverifiable',
          'groups_unsupported',
          'A signer group in the proof says something about one of its members that this package does not know.',
        );
      }
      const { signerId, kind, value } = seat;
      if (typeof signerId !== 'string' || typeof kind !== 'string' || typeof value !== 'string') {
        return malformed('A member a signer group names has no id, kind or value.');
      }
      if (kind !== 'did' && kind !== 'email') {
        return refuse(
          'unverifiable',
          'groups_unsupported',
          'A signer group in the proof names a member in a way this package does not know.',
        );
      }
      named.push({ signerId, kind, value });
    }
    // Before the hash is made again: a list not written the one allowed way
    // is not hashed at all. Two values joined by a line feed would otherwise
    // make the very text another list makes.
    const madeAgain = membersHashOf(groupId, named);
    if (madeAgain === null) {
      return refuse(
        'invalid',
        'group_members_malformed',
        "A signer group's members are not written the one way their hash allows: lowercase UUIDs for the group and each member, a DID or the SHA-256 of an address for each, in order of member id, each once.",
      );
    }
    if (madeAgain !== membersHash) {
      return refuse(
        'invalid',
        'group_members_hash_mismatch',
        'A signer group in the proof states a hash of its members that is not the hash of the members it names.',
      );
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
    // Every member exactly once: `signed` and `notSigned` together are the
    // group, no member left out and nobody added.
    const accounted = [...(signed as string[]), ...absent.map((member) => member.signerId)];
    if (accounted.length !== size) {
      return refuse(
        'invalid',
        'group_size_mismatch',
        'A signer group in the proof does not account for each of its members once: those listed as signed and as not signed are more or fewer than its size.',
      );
    }
    const seatIds = new Set(named.map((seat) => seat.signerId));
    if (named.length !== size || accounted.some((id) => !seatIds.has(id))) {
      return refuse(
        'invalid',
        'group_members_mismatch',
        'The members a signer group names are not the members it lists as signed and as not signed.',
      );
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
    groups.push({
      groupId,
      name,
      threshold,
      size,
      met,
      signed: signed as string[],
      notSigned: absent,
      members: named,
      membersHash: madeAgain,
    });
  }
  return { ok: true, groups };
}

/** An entry signed with the signer's own key. Its request (`payload`) names the group. */
const signedWithOwnKey = (entry: Json) => entry.assurance === 'device_key' || entry.assurance === undefined;
/** An entry that stands on BKey's record of an email-link signing. The record names the group. */
const signedFromEmailLink = (entry: Json) => entry.assurance === 'email_link';

/** What a member signs of their group: these members and no others. */
const QUORUM_MEMBERS = ['groupId', 'groupName', 'threshold', 'size', 'membersHash'];

const out = (finding: Finding) => ({ ...finding, keyBinding: null, fields: [] });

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
    "What this signer signed about their signer group is not what the proof says of the group: another group, name, threshold, size or list of members, or a group on one side and none on the other.",
};

const NO_RULE_IN_RECORD: Finding = {
  status: 'invalid',
  reason: 'quorum_mismatch',
  detail:
    "The proof counts this signer toward a signer group, but they signed from a link the sender's own product showed them, and BKey's record of such a signing names no group. Nothing they signed says they signed under the group's rule.",
};

const SEAT_MISMATCH: Finding = {
  status: 'invalid',
  reason: 'group_seat_mismatch',
  detail:
    "This signer is listed in a signer group under a member's seat that is not theirs: the group's members, as every member signed them, name another DID or another address for it.",
};

export interface GroupBinding {
  /** The signers, in order, with every signer out of place marked. */
  signers: SignerResult[];
  /**
   * Members whose signature and signed rule check, in a seat named by
   * address, who signed with an account. The file cannot show the account is
   * that address's. Not counted.
   */
  seatUnconfirmed: ReadonlySet<string>;
}

/**
 * Tie each signer to the group they signed under, both ways round, and to
 * their own seat in it.
 *
 * A signer whose signed rule names a group must be counted in exactly that
 * group, as stated, with the members hash made here from `members`; a signer
 * a group counts must have signed a rule that names it. With no `groups` in
 * the proof, `groups` is empty here, and a rule that names a group is a
 * mismatch: the list was removed.
 *
 * The rule is read only from what was verified. For a signer with their own
 * key it is `payload.quorum`, and the signature over the text that names the
 * payload by hash has checked. For an email-link signer it is `quorum` in the
 * payload of BKey's record, taken from `records`, which holds a payload only
 * when the record's signature verified and it names this signer entry. A
 * signer whose own result is not `valid` is left as they are: nothing of
 * theirs is read.
 *
 * The seat: for a seat named by DID, that DID signed; for a seat named by
 * address, BKey's record of an email-link signing names that address by its
 * hash. A seat named by address that was signed with an account can be
 * neither confirmed nor refuted from the file (`seatUnconfirmed`).
 *
 * Marks `invalid` a signer whose rule is not the group's (`quorum_mismatch`)
 * or who sits in another member's seat (`group_seat_mismatch`), and
 * `unverifiable` (`groups_unsupported`) one whose rule matches but carries a
 * member this package does not know: never counted, never a pass.
 */
export function bindSignersToGroups(
  groups: readonly StatedGroup[],
  entries: readonly Json[],
  signers: readonly SignerResult[],
  records: ReadonlyMap<string, Json>,
): GroupBinding {
  const groupOf = new Map<string, StatedGroup>();
  for (const group of groups) for (const id of group.signed) groupOf.set(id, group);
  const seatUnconfirmed = new Set<string>();
  const bound = signers.map((signer, index) => {
    const entry = entries[index]!;
    const group = groupOf.get(signer.signerId);
    const withGroup: SignerResult = group ? { ...signer, groupId: group.groupId } : signer;
    if (signer.status !== 'valid') return withGroup;
    const ownKey = signedWithOwnKey(entry);
    const emailLink = signedFromEmailLink(entry);
    const verifiedRecord = emailLink ? records.get(signer.signerId) : undefined;
    if (!ownKey && !verifiedRecord) {
      // A signer the sender vouched for. BKey's record of them names no
      // group, so a group cannot count them.
      return group ? { ...withGroup, ...out(NO_RULE_IN_RECORD) } : withGroup;
    }
    const signedRule = ownKey ? record(entry.payload)?.quorum : verifiedRecord!.quorum;
    if (signedRule === undefined && !group) return withGroup;
    const rule = record(signedRule);
    const holds =
      rule !== null &&
      group !== undefined &&
      rule.groupId === group.groupId &&
      rule.groupName === group.name &&
      rule.threshold === group.threshold &&
      rule.size === group.size &&
      rule.membersHash === group.membersHash;
    if (!holds) return { ...withGroup, ...out(MISMATCH) };
    // The same hazard as an unknown member of a group in the proof, on the
    // signed side: a later server could add a weight or a veto here, the
    // five members above would still match, and the seat would be counted
    // under a rule this package does not know.
    if (Object.keys(rule).some((key) => !QUORUM_MEMBERS.includes(key))) {
      return { ...withGroup, ...out(UNKNOWN_RULE) };
    }
    const seat = group.members.find((member) => member.signerId === signer.signerId);
    if (!seat) return { ...withGroup, ...out(SEAT_MISMATCH) };
    if (seat.kind === 'did') {
      return ownKey && entry.signerDid === seat.value ? withGroup : { ...withGroup, ...out(SEAT_MISMATCH) };
    }
    if (verifiedRecord) {
      return verifiedRecord.signerEmailSha256 === seat.value ? withGroup : { ...withGroup, ...out(SEAT_MISMATCH) };
    }
    seatUnconfirmed.add(signer.signerId);
    return withGroup;
  });
  return { signers: bound, seatUnconfirmed };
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
 *   (`signerEmailSha256`), read from the record once its signature verified.
 *   That record is signed by BKey for one signer row, so the row id and this
 *   hash are all that tell two such members apart.
 *
 * Null when the entry gives nothing to tell them apart by: such a member is
 * not counted. Called only for an entry whose own checks passed.
 */
function identitiesOf(entry: Json, verifiedRecord: Json | undefined): string[] | null {
  if (signedWithOwnKey(entry)) {
    const key = typeof entry.publicKeyMultibase === 'string' ? decodeSigningKey(entry.publicKeyMultibase) : null;
    if (typeof entry.signerDid !== 'string' || !key) return null;
    return [`did:${entry.signerDid}`, `key:${key.type}:${toHex(key.raw)}`];
  }
  const mailbox = verifiedRecord?.signerEmailSha256;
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
 * `bindSignersToGroups`, whose answer is `binding`). `entries` are the
 * proof's signer entries, in the order of the signers; `records` holds BKey's
 * record of each email-link signer whose record verified.
 *
 * What is counted is distinct members in their own seats, not entries: a
 * member counts only when their own result is `valid` (which, after the
 * binding, says they signed this group's rule and members and sit in their
 * own seat), their seat could be confirmed from the file, and no member
 * counted before them in the group is the same signer (`identitiesOf`).
 *
 * As in the server's check, one member out of place refuses the group whether
 * or not the threshold is reached without them: a member who signed another
 * rule or sits in another's seat, or one signer standing as two members. The
 * proof's `met` cannot make a group pass; a proof that itself says a group
 * fell short is refused, since no document completes that way.
 */
export function settleGroups(
  groups: readonly StatedGroup[],
  binding: GroupBinding,
  entries: readonly Json[],
  records: ReadonlyMap<string, Json>,
): GroupResult[] {
  const { signers, seatUnconfirmed } = binding;
  const byId = new Map(signers.map((signer, index) => [signer.signerId, { signer, entry: entries[index]! }]));
  return groups.map((group) => {
    const listed = group.signed.map((id) => byId.get(id)!);
    const counted: SignerResult[] = [];
    const seen = new Set<string>();
    let sameSignerTwice = false;
    let indistinct = false;
    for (const { signer, entry } of listed) {
      if (signer.status !== 'valid' || seatUnconfirmed.has(signer.signerId)) continue;
      const identities = identitiesOf(entry, records.get(signer.signerId));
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
    const outOfPlace = listed.find(
      ({ signer }) => signer.reason === 'quorum_mismatch' || signer.reason === 'group_seat_mismatch',
    );
    const seatsOpen = listed.filter(({ signer }) => signer.status === 'valid' && seatUnconfirmed.has(signer.signerId));
    const unchecked = listed.filter(({ signer }) => signer.status === 'unverifiable');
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
    } else if (outOfPlace) {
      finding = {
        status: 'invalid',
        reason: outOfPlace.signer.reason!,
        detail:
          outOfPlace.signer.reason === 'group_seat_mismatch'
            ? "A signer this group lists as signed sits in a seat that is not theirs: the group's members name someone else for it. One member out of place refuses the group."
            : 'A signer this group lists as signed did not sign under its rule and members as the proof states them. One member out of place refuses the group.',
      };
    } else if (met && group.met) {
      finding = { status: 'valid' };
    } else if (met) {
      finding = {
        status: 'invalid',
        reason: 'group_threshold_not_met',
        detail: 'The proof itself says this group did not reach its threshold. A completed document never has such a group.',
      };
    } else if (counted.length + unchecked.length >= group.threshold) {
      finding = {
        status: 'unverifiable',
        reason: 'group_threshold_unconfirmed',
        detail: `Only ${counted.length} of this group's signatures could be checked; ${group.threshold} are required. The others could not be checked either way.`,
      };
    } else if (counted.length + unchecked.length + seatsOpen.length >= group.threshold) {
      finding = {
        status: 'unverifiable',
        reason: 'group_seat_unconfirmed',
        detail: `${counted.length} of this group's members could be counted; ${group.threshold} are required. The threshold is reached only with a member who was invited by email address and signed with an account: their signature checks, but the file cannot show that the account is that address's. BKey's own check can; this one cannot.`,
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
      seatUnconfirmed: seatsOpen.map(({ signer }) => signer.signerId),
      notSigned: group.notSigned,
      members: group.members,
      membersHash: group.membersHash,
      summary: groupSummary(group.threshold, group.size, counted.map(signerLabel)),
    };
  });
}
