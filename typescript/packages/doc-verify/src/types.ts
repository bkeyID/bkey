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
  | 'assurance_unknown';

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
  /** What was checked, and passed or failed. */
  checked: CheckNote[];
  /** What this result does not tell you. Read it before relying on `valid`. */
  notChecked: CheckNote[];
}
