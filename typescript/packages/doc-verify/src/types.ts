// copyright © 2026 bkey inc. all rights reserved.

import type { ServerKey } from './attestation.js';
import type { ExtractOptions, ExtractReason } from './extract.js';
import type { FieldType, FieldValue } from './fields.js';

/**
 * `valid`: every check this package makes was made and passed.
 * `invalid`: a check was made and failed.
 * `unverifiable`: a check could not be made (it needs the network, a file
 * that was not supplied, or a kind of proof this version does not know).
 * It is never a pass, and it is not a finding against the document either.
 */
export type Status = 'valid' | 'invalid' | 'unverifiable';

export type ReasonCode =
  | ExtractReason
  /** The proof says it is a version this package does not know (or has none). */
  | 'proof_version_unsupported'
  /** A version 2 proof that carries field values: not a version 2 anyone checked. */
  | 'proof_fields_unexpected'
  /** A version 3 proof in which no signer has field values. */
  | 'proof_fields_missing'
  /** A field of a kind other than text or checkbox. */
  | 'field_type_unknown'
  /** More signers than this package reads in one proof. */
  | 'proof_limits_exceeded'
  /** This package failed in a way it did not foresee. Says nothing about the proof. */
  | 'internal_error'
  /** Two signer entries with one `signerId`. */
  | 'signer_duplicate'
  /** The original supplied does not hash to the proof's `documentHash`. */
  | 'document_hash_mismatch'
  /** No original was supplied, so the PDF's content was not tied to what was signed. */
  | 'original_not_supplied'
  /** The entry lacks the signature, the signed text, the DID or the key id. */
  | 'no_signature'
  /** The signed text is not a document request addressed to this signer's DID. */
  | 'request_mismatch'
  /** The signed text does not name this payload, or the payload names another envelope or document. */
  | 'payload_mismatch'
  /** The proof is for another envelope than the `envelopeId` the caller expected. */
  | 'envelope_mismatch'
  /** The signature does not verify over the signed text with the key in the proof. */
  | 'bad_signature'
  /** The field values shown are not the ones the signer signed. */
  | 'field_values_mismatch'
  /** The proof holds no public key for this signer. */
  | 'key_not_in_proof'
  /** The key is not the one the DID is named after, and no `resolveDid` was given. */
  | 'did_resolution_required'
  /** `resolveDid` threw, or returned something that is not this DID's document. */
  | 'did_resolution_failed'
  /** `resolveDid` found no document for the DID. */
  | 'did_not_found'
  /** The DID's document does not list this key for assertions today. */
  | 'key_not_listed'
  /** A signer with no key (email link, or a link from the sender): checking BKey's record of it needs BKey's key. */
  | 'server_key_required'
  /** Set by the command-line tool: `--online` asked for BKey's keys and the request failed. */
  | 'server_key_fetch_failed'
  /** None of the `serverKeys` given is the one BKey's record was signed with. */
  | 'server_key_not_found'
  /** Keys with the record's key id were given, but none this runtime could check with. */
  | 'server_key_unusable'
  /**
   * A signer with no key: BKey's record is missing, its signature does not
   * verify, or it is a record of another kind than the entry says (an
   * email-link record for a sender-vouched signer, or the reverse).
   */
  | 'bad_attestation'
  /**
   * A signer with no key: BKey's record names another envelope, signer,
   * document or way of signing; or, for a sender-vouched signer, names nobody
   * who vouches, or another sender than the entry does.
   */
  | 'attestation_mismatch'
  /** A way of signing this package does not know. */
  | 'assurance_unknown'
  /** The proof's `groups` is not a list of signer groups, or a group in it is missing a part. */
  | 'groups_malformed'
  /**
   * A signer group in the proof, or what a member signed about their group
   * (`payload.quorum`), says something this package does not know, which
   * could change what it means.
   */
  | 'groups_unsupported'
  /**
   * One member listed twice (in two groups, twice in one, or as signed and
   * not signed), two groups with one id, or one signer standing as two
   * members of a group: the same DID, key or address under two ids.
   */
  | 'group_member_duplicate'
  /** A group counts as signed a member who has no entry in the proof's `signers`. */
  | 'group_member_unknown'
  /** Someone a group lists as not having signed (not needed, declined, did not sign) is among the signers. */
  | 'group_non_signer_signed'
  /** A group's `signed` and `notSigned` do not together hold each of its members once: more or fewer than its size. */
  | 'group_size_mismatch'
  /** A group does not say who its members are (`members` and `membersHash`). There is no older form to read. */
  | 'group_members_missing'
  /**
   * A group's `members` are not written the one way their hash allows:
   * lowercase UUIDs, a DID or 64 hex digits for each, in order of member id,
   * each once. Such a list is never hashed.
   */
  | 'group_members_malformed'
  /** A group's `membersHash` is not the hash of the `members` it names. */
  | 'group_members_hash_mismatch'
  /** The ids a group's `members` names are not exactly those in its `signed` and `notSigned`. */
  | 'group_members_mismatch'
  /**
   * What a member signed about their group (in their request, or in BKey's
   * record of an email-link signing) is not what the proof says of it:
   * another group, name, threshold, size or list of members, or only one of
   * the two names a group.
   */
  | 'quorum_mismatch'
  /** A signer is listed under a member's seat that the group's members name another DID or address for. */
  | 'group_seat_mismatch'
  /**
   * A group reaches its threshold only with a member invited by address who
   * signed with an account. The file cannot show the account is that
   * address's.
   */
  | 'group_seat_unconfirmed'
  /**
   * `expectedSigners` was given and this signer is not one of them: their
   * signature checks, but by a DID you did not name (or by no DID at all).
   */
  | 'signer_not_expected'
  /**
   * `expectedSigners` names a DID with no signature that counts here: no
   * signer has it (`invalid`), or the one who has it did not check or was
   * not counted in their signer group (`unverifiable`).
   */
  | 'expected_signer_missing'
  /** Fewer of a group's signatures check than its threshold, or the proof itself says it fell short. */
  | 'group_threshold_not_met'
  /** A group reaches its threshold only with signatures that could not be checked either way. */
  | 'group_threshold_unconfirmed';

export interface Finding {
  status: Status;
  /** Present unless `status` is `valid`. */
  reason?: ReasonCode;
  /** One plain sentence for a person. Do not parse it. */
  detail?: string;
}

/** The parts of a DID document this package reads. */
export interface DidDocument {
  id: string;
  verificationMethod?: {
    id: string;
    publicKeyMultibase?: string;
    revokedAt?: string;
    [member: string]: unknown;
  }[];
  assertionMethod?: unknown[];
  [member: string]: unknown;
}

/**
 * Look a DID up. Return its document, or null when there is none. Throwing
 * is reported as `did_resolution_failed`. This package never calls the
 * network itself: this function is the only way it can.
 */
export type DidResolver = (did: string) => Promise<DidDocument | null>;

export interface VerifyOptions extends ExtractOptions {
  /**
   * The document as it was before signing (the file that was sent out for
   * signature). Its SHA-256 is what every signer signed. Without it the
   * result is never `valid`: see `original_not_supplied`.
   */
  original?: Uint8Array | ArrayBuffer;
  /**
   * The envelope (signing request) this PDF is expected to be the signed copy
   * of. A sound proof for any other envelope is `invalid`
   * (`envelope_mismatch`). Compared without regard to letter case.
   */
  envelopeId?: string;
  /**
   * The DIDs you expect to have signed, each got from its signer by some way
   * other than this file. Anyone can make a key, name a DID after it and
   * write a proof under it: without this, `valid` says only that the keys in
   * the file signed. With it, every DID named must have a signature that
   * checks (and, for a member of a signer group, was counted in the group),
   * or the result is `expected_signer_missing`; and every signer whose DID
   * is not named, or who has none, is `unverifiable` (`signer_not_expected`).
   * Compared exactly, letter for letter. An empty list expects nobody.
   */
  expectedSigners?: readonly string[];
  /** Called only for a signer whose key is not the one their DID is named after. */
  resolveDid?: DidResolver;
  /**
   * BKey's published keys, for a signer who signed from an email link and so
   * has no key of their own, and for one the sender vouched for
   * (`embedded_sender_vouched`). Get them from BKey yourself (`fetchBkeyServerKeys`
   * in `@bkey/doc-verify/network`); the URL a proof names for them is part of
   * the file being checked and is never used.
   */
  serverKeys?: readonly ServerKey[];
}

/** One answer a signer gave in a box on the document. */
export interface SignedField {
  id: string;
  type: FieldType;
  label: string | null;
  value: FieldValue;
  /**
   * True when the proof says the page does not show the whole value. Not
   * signed: `value` is, and is always whole.
   */
  truncated: boolean;
}

export interface SignerResult extends Finding {
  /** Position in the proof's `signers` list. */
  index: number;
  signerId: string;
  /**
   * `device_key`, `email_link`, `embedded_sender_vouched`, or whatever else
   * the proof says. The three are not one scale to be read loosely:
   * `embedded_sender_vouched` means nobody showed control of a key or of a
   * mailbox, and the sender alone says who signed. See `identityStatement`.
   */
  assurance: string | null;
  /** Device-key signers only; null for an email-link signer, whose record names no DID. */
  signerDid: string | null;
  /** Device-key signers only; null for an email-link signer. */
  verificationMethod: string | null;
  /**
   * The server's word for when they signed. For a device-key signer no
   * signature covers it; for an email-link signer it is from BKey's signed
   * record, and null until that record has been checked.
   */
  signedAt: string | null;
  /**
   * Signers with no key only (email link, or a link from the sender): the
   * name they typed, from BKey's signed record. Null until that record has
   * been checked.
   */
  typedName: string | null;
  /**
   * Present only for a signer who signed from a link the sender's own product
   * showed them (`assurance` `embedded_sender_vouched`): the sender who
   * vouches for who they were, by the name in BKey's signed record. Null
   * until that record has been checked. BKey did not identify this signer.
   */
  identifiedBy?: string | null;
  /**
   * Present only for such a signer, whatever their `status`: "Identified by
   * <sender>, not by BKey", or "Identified by the sender, not by BKey" until
   * the record that names the sender has been checked. Show it wherever the
   * signer is shown.
   */
  identityStatement?: string;
  /**
   * How the key was tied to the DID: it is the key the DID is named after
   * (`self_certifying`), or the DID's document lists it today (`resolved`).
   * Null when it was not tied.
   */
  keyBinding: 'self_certifying' | 'resolved' | null;
  /**
   * The answers this signer signed. Empty unless they checked out. In reading
   * order by the positions in the signed request; for an email-link signer,
   * whose record names no positions, by field id.
   */
  fields: SignedField[];
  /**
   * Present only for a signer a signer group lists as signed: that group's
   * `groupId` in `VerifyResult.groups`.
   */
  groupId?: string;
}

/** Why a member of a signer group is not among the signers, in the proof's word. */
export type GroupOutcome = 'not_needed' | 'declined' | 'did_not_sign';

/**
 * One signer group ("any M of these N must sign"). `status` is `valid` only
 * when at least `threshold` of its members have a result of `valid`, signed
 * the group's rule and members, and sit in their own seats, with no listed
 * member out of place: counted here, never read from the proof.
 */
export interface GroupResult extends Finding {
  groupId: string;
  name: string;
  /** How many members had to sign. */
  threshold: number;
  /** How many members the group had. */
  size: number;
  /** Whether `signed` holds at least `threshold` members. Counted, not the proof's `met`. */
  met: boolean;
  /**
   * `signerId`s of the distinct members whose signature checks, who signed
   * this group's rule and members, in their own seats. Only these count.
   */
  signed: string[];
  /**
   * `signerId`s the proof lists as signed that were not counted: the
   * signature did not check or could not be checked, they signed another
   * rule or sit in another member's seat, their seat could not be confirmed
   * (`seatUnconfirmed`), or the signer is one already counted under another
   * id.
   */
  notCounted: string[];
  /**
   * Among `notCounted`: members whose signature and signed rule check, in a
   * seat the sender named by email address, who signed with an account. The
   * file cannot show that the account is that address's, so they are not
   * counted here. BKey's own check counts them when its records say so.
   */
  seatUnconfirmed: string[];
  /**
   * The members who are not signers of this document, and why. Who they are
   * is in `members`, which every member who signed signed. Their names and
   * why they did not sign are the proof's word: no signature covers those.
   */
  notSigned: { signerId: string; name: string | null; outcome: GroupOutcome }[];
  /**
   * Every member of the group, in order of `signerId`. `did`: the member's
   * DID. `email`: the SHA-256 (hex) of the address the sender invited,
   * trimmed and lowercased; the address itself is not in the proof.
   */
  members: { signerId: string; kind: 'did' | 'email'; value: string }[];
  /** The hash of `members` each counted member signed: made here from `members`, never read from the proof. */
  membersHash: string;
  /** One line for a person: "2 of 3 required; 2 signed (A and B)". Do not parse it. */
  summary: string;
}

export interface CheckNote {
  code: string;
  /** One plain sentence. */
  text: string;
}

export interface VerifyResult extends Finding {
  /** What the proof says about itself. Null when no proof could be read. */
  proof: {
    version: number;
    /** The envelope (`signingRequestBundleId`). */
    envelopeId: string;
    /** SHA-256 of the document as it was before signing. */
    documentHash: string;
    created: string | null;
    verificationUrl: string | null;
  } | null;
  /** Whether the original supplied is the document the proof names. */
  document: Finding;
  signers: SignerResult[];
  /**
   * Present only when the proof has signer groups: one entry per group. A
   * document with no group has no such member, and every entry in `signers`
   * is all there is to report.
   */
  groups?: GroupResult[];
  /** Present only when `expectedSigners` was given: the DIDs it named, each once. */
  expectedSigners?: string[];
  /** What was checked, and passed or failed. */
  checked: CheckNote[];
  /** What this result does not tell you. Read it before relying on `valid`. */
  notChecked: CheckNote[];
}
