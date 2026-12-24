// copyright © 2025-2026 bkey inc. all rights reserved.

// Types for the document-signing API (`/v1/doc-signing`). Field names are the
// API's own, so a response can be passed around without translation.

/** Lifecycle of a signature request ("envelope"). */
export type EnvelopeStatus =
  | 'draft'
  | 'active'
  | 'finalizing'
  | 'completed'
  | 'voided'
  | 'expired'
  | 'failed';

/** Statuses an envelope never leaves. */
export const TERMINAL_ENVELOPE_STATUSES: readonly EnvelopeStatus[] = [
  'completed',
  'voided',
  'expired',
  'failed',
];

export type SignerStatus = 'pending' | 'notified' | 'signed' | 'rejected' | 'expired';
export type SignerRole = 'signer' | 'viewer' | 'cc';
export type SigningOrder = 'parallel' | 'sequential';
export type PlacementType = 'signature' | 'initials' | 'date';

/**
 * Where a signer's mark goes on a page. `x`, `y`, `width` and `height` are
 * fractions of the page (0–1), measured from the page's top-left corner.
 */
export interface Placement {
  /** 1-based page number. */
  pageNumber: number;
  x: number;
  y: number;
  width: number;
  height: number;
  /** Defaults to `signature`. */
  type?: PlacementType;
}

/** A signer as sent to `createEnvelope`. One of `signerDid` or `signerEmail` is required. */
export interface SignerInput {
  signerDid?: string;
  signerEmail?: string;
  signerName?: string;
  /** Defaults to `signer`. `viewer` and `cc` sign nothing. */
  role?: SignerRole;
  /** Step in a sequential envelope, from 1. Defaults to 1. */
  stepOrder?: number;
  /** At least one; the API rejects a signer with none. */
  placements: Placement[];
}

/**
 * A signer as accepted by `sendForSignature`: a bare email address or DID, or
 * a `SignerInput` whose `placements` may be left out (a default box on the
 * last page is used).
 */
export type SignerShorthand =
  | string
  | (Omit<SignerInput, 'placements'> & { placements?: Placement[] });

export interface DocSigningDocument {
  id: string;
  ownerDid: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  pageCount: number;
  /** SHA-256 of the uploaded bytes, lower-case hex. */
  sha256Hash: string;
  status: string;
  createdAt: string;
  updatedAt: string;
}

export interface EnvelopeSigner {
  id: string;
  signingRequestBundleId: string;
  signerDid: string | null;
  signerEmail: string | null;
  signerName: string | null;
  role: SignerRole;
  stepOrder: number;
  status: SignerStatus;
  signedAt: string | null;
  rejectedAt: string | null;
  rejectionReason: string | null;
  notifiedAt: string | null;
  createdAt: string;
  updatedAt: string;
  /** Present on `get`; absent on the response to `createEnvelope`. */
  placements?: (Placement & { id: string; signerId: string })[];
}

export interface Envelope {
  id: string;
  ownerDid: string;
  documentId: string;
  title: string;
  description: string | null;
  signingOrder: SigningOrder;
  status: EnvelopeStatus;
  currentStep: number;
  expiresAt: string | null;
  completedAt: string | null;
  voidedAt: string | null;
  voidReason: string | null;
  createdAt: string;
  updatedAt: string;
  /** Present on `createEnvelope` and `get`; absent on `send` and `list`. */
  signers?: EnvelopeSigner[];
}

export interface CreateEnvelopeInput {
  /** Id returned by `uploadDocument`. */
  documentId: string;
  /** Shown to every signer. 1–500 characters. */
  title: string;
  /** Up to 2000 characters. Stored with the envelope. */
  description?: string;
  /** Defaults to `parallel`. */
  signingOrder?: SigningOrder;
  signers: SignerInput[];
  /** 1–365. The server's default (30) applies when omitted. */
  expiresInDays?: number;
}

export interface UploadDocumentInput {
  /** The PDF's bytes. */
  file: Uint8Array | ArrayBuffer;
  filename: string;
  /** Only `application/pdf` is accepted, and is the default. */
  mimetype?: string;
}

export interface ListEnvelopesParams {
  status?: EnvelopeStatus;
  /** 1–100. The server's default is 50. */
  limit?: number;
}

/**
 * One page of a list. The API returns the newest `limit` envelopes and has no
 * cursor yet, so `nextCursor` is always `null` today; it is here so that
 * adding the cursor will not change this shape.
 */
export interface DocSigningPage<T> {
  items: T[];
  nextCursor: string | null;
}

export interface AuditEvent {
  id: string;
  signingRequestBundleId: string;
  signerId: string | null;
  actorDid: string | null;
  /** e.g. `envelope.activated`, `signer.signed`, `signer.rejected`, `envelope.completed`. */
  eventType: string;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface DocumentDownload {
  /** Short-lived link to the PDF as it was uploaded. Fetch it without credentials. */
  url: string;
  filename: string;
  pageCount: number;
}

export interface VerifiedSigner {
  signerDid: string | null;
  signerName: string | null;
  role: SignerRole;
  status: SignerStatus;
  signedAt: string | null;
  /** `null` when this row has nothing to check (a viewer, or a signer who has not signed). */
  signatureValid: boolean | null;
  signatureFailure: string | null;
}

export interface VerificationResult {
  /** True when the envelope completed, every signer signed, and every signature checks now. */
  verified: boolean;
  signingRequestBundleId: string;
  title: string | null;
  completedAt: string | null;
  /** SHA-256 (hex) of the signed copy the server produced. */
  sha256Hash: string;
  /** SHA-256 (hex) of the document as uploaded — the hash each signer signed. */
  documentHash: string | null;
  signatureProof: Record<string, unknown>;
  signers: VerifiedSigner[];
}

export interface DocSigningCallOptions {
  /** Abort the call. */
  signal?: AbortSignal;
  /** Deadline for one HTTP request, in milliseconds. */
  timeoutMs?: number;
}

export interface DocSigningWriteOptions extends DocSigningCallOptions {
  /**
   * Sent as `X-Idempotency-Key`. Repeat a call with the same key and the same
   * input and the server replays the first response instead of acting twice.
   * 1–128 printable ASCII characters. A fresh key is generated when omitted.
   */
  idempotencyKey?: string;
}

export interface SendForSignatureInput {
  file: Uint8Array | ArrayBuffer;
  filename: string;
  /** Defaults to the filename without `.pdf`. */
  title?: string;
  description?: string;
  /**
   * Defaults to `parallel`. With `sequential`, a signer given without a
   * `stepOrder` gets its place in `signers` (1, 2, 3, ...).
   */
  signingOrder?: SigningOrder;
  signers: SignerShorthand[];
  expiresInDays?: number;
}

export interface SendForSignatureResult {
  document: DocSigningDocument;
  /** The activated envelope, with its signers. */
  envelope: Envelope;
}

export interface WaitForCompletionOptions {
  /** Give up after this long. Default 5 minutes. */
  timeoutMs?: number;
  /** First delay between polls. Default 2 s; grows by half each poll. */
  pollIntervalMs?: number;
  /** Ceiling for the delay. Default 15 s. */
  maxPollIntervalMs?: number;
  signal?: AbortSignal;
  /** Called with each envelope read. */
  onPoll?: (envelope: Envelope) => void;
}
