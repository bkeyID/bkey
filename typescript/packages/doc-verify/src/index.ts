// copyright © 2026 bkey inc. all rights reserved.

export {
  DEFAULT_MAX_PDF_BYTES,
  DEFAULT_MAX_PROOF_BYTES,
  PROOF_FILE_NAME,
  extractProof,
  type ExtractOptions,
  type ExtractReason,
  type ExtractResult,
} from './extract.js';
export {
  FIELD_TYPES,
  fieldValuesCanonical,
  fieldValuesHash,
  type FieldType,
  type FieldValue,
  type FieldValuesInput,
  type HashedField,
} from './fields.js';
export { canonicalSha256Hex, canonicalize } from './canonical.js';
export {
  decodeSigningKey,
  verifyTextSignature,
  type SigningKey,
  type SigningKeyType,
} from './keys.js';
export type {
  CheckNote,
  DidDocument,
  DidResolver,
  Finding,
  GroupOutcome,
  GroupResult,
  ReasonCode,
  SignedField,
  SignerResult,
  Status,
  VerifyOptions,
  VerifyResult,
} from './types.js';
export { identityStatement, isDid, verifyPdf, verifyProof } from './verify.js';
export {
  EMBEDDED_ATTESTATION_TYP,
  GUEST_ATTESTATION_TYP,
  type AttestationMethod,
  type ServerKey,
} from './attestation.js';
export { exitCodeFor, formatResult, jsonLine, printable, signerLabel } from './format.js';
export { groupSummary, membersHashOf, membersWellFormed, type GroupSeat } from './groups.js';
