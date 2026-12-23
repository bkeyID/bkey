// copyright © 2025-2026 bkey inc. all rights reserved.

export { BKey, BKeyTokenError } from './client.js';
export {
  pollAccessRequest,
  pollStoreRequest,
  pollCheckoutRequest,
  pollX402Authorization,
  POLL_INTERVAL_MS,
  DEFAULT_APPROVAL_TIMEOUT_MS,
} from './poll.js';
export type {
  BKeyConfig,
  ActionDetails,
  ApprovalResult,
  CibaInitiateResponse,
  CibaTokenResponse,
  AccessRequestInput,
  AccessStatus,
  StoreRequestInput,
  StoreStatus,
  CheckoutRequestInput,
  CheckoutStatus,
  X402AuthorizeInput,
  X402AuthorizeResponse,
  X402PollResponse,
  X402SignedPayload,
  X402WalletInfo,
  SpendingLimit,
  MppAuthorizeInput,
  MppAuthorizeResponse,
  MppPollResponse,
} from './types.js';
export {
  DocSigningClient,
  DocSigningError,
  DocSigningIncompleteError,
  DocSigningTimeoutError,
  defaultPlacement,
  MAX_DEFAULT_PLACEMENTS,
  MIN_POLL_INTERVAL_MS,
} from './doc-signing.js';
export type {
  DocSigningErrorCode,
  DocSigningErrorReason,
  DocSigningTransport,
} from './doc-signing.js';
export { TERMINAL_ENVELOPE_STATUSES } from './doc-signing-types.js';
export type {
  AuditEvent,
  CreateEnvelopeInput,
  DocSigningCallOptions,
  DocSigningDocument,
  DocSigningPage,
  DocSigningWriteOptions,
  DocumentDownload,
  Envelope,
  EnvelopeSigner,
  EnvelopeStatus,
  ListEnvelopesParams,
  Placement,
  PlacementType,
  SendForSignatureInput,
  SendForSignatureResult,
  SignerInput,
  SignerRole,
  SignerShorthand,
  SignerStatus,
  SigningOrder,
  UploadDocumentInput,
  VerificationResult,
  VerifiedSigner,
  WaitForCompletionOptions,
} from './doc-signing-types.js';
