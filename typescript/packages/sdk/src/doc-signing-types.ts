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

/**
 * `not_needed`: a member of a signer group that closed before they answered.
 * Not a decline and not an expiry; they can no longer sign.
 */
export type SignerStatus =
  | 'pending'
  | 'notified'
  | 'signed'
  | 'rejected'
  | 'expired'
  | 'not_needed';

/**
 * How a signer is asked. `email` (the default): BKey sends the request, and
 * reminders. `embedded`: BKey sends them no email at all; your product shows
 * them the signing page from a link made with `createEmbeddedLink`.
 */
export type SignerDelivery = 'email' | 'embedded';

/**
 * The OAuth scope for embedded signing: `createEmbeddedLink`, and creating an
 * envelope with a signer whose `deliverBy` is `embedded`. No other scope
 * implies it, `docsign:send` included, and only an OAuth client can hold it.
 */
export const DOCSIGN_EMBED_SCOPE = 'docsign:embed';

/**
 * How a signature was made, as the public check reports it. `device_key`: the
 * signer's own key, on their phone. `email_link`: from a link sent to their
 * address, so someone with access to that mailbox signed.
 * `embedded_sender_vouched`: from a link the sender's product showed them;
 * nobody showed control of a key or a mailbox, the sender vouches for who
 * signed, and BKey did not check. Never show the last as either of the others.
 */
export type SignerAssurance = 'device_key' | 'email_link' | 'embedded_sender_vouched';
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

/** A box the signer fills in before signing. The server stamps the answer on the page, and the signature covers it. */
export type FillInFieldType = 'text' | 'checkbox';

export const TEXT_FIELD_PRESETS = ['full_name', 'email', 'company', 'title'] as const;
export type TextFieldPreset = (typeof TEXT_FIELD_PRESETS)[number];

/** The API's limits on fill-in fields. Boxes are placements and fields together. */
export const FILL_IN_FIELD_LIMITS = {
  boxesPerSigner: 100,
  boxesPerEnvelope: 200,
  labelLength: 200,
  /** Characters in a text answer; a field may set a lower `maxLength`. */
  textLength: 255,
  prefillLength: 1024,
} as const;

interface FillInFieldBox {
  /** Placed as a `Placement` is: 1-based page, fractions of the page from its top-left corner. */
  pageNumber: number;
  x: number;
  y: number;
  width: number;
  height: number;
  /** Defaults to `true`. A required checkbox must be ticked. */
  required?: boolean;
  /** Shown to the signer and kept in the proof. 1 to 200 characters. */
  label?: string | null;
  /** `true`: the signer sees `prefill` and cannot change it. Needs a `prefill`. */
  readOnly?: boolean;
}

export interface TextFillInField extends FillInFieldBox {
  type: 'text';
  /** `preset: 'email'` makes the answer an email address; `maxLength` is 1 to 255. */
  options?: { preset?: TextFieldPreset; maxLength?: number } | null;
  /** A suggested answer, or with `readOnly` the answer. */
  prefill?: string | null;
}

export interface CheckboxFillInField extends FillInFieldBox {
  type: 'checkbox';
  options?: null;
  prefill?: boolean | null;
}

export type FillInField = TextFillInField | CheckboxFillInField;

/** A signer as sent to `createEnvelope`. One of `signerDid` or `signerEmail` is required. */
export interface SignerInput {
  signerDid?: string;
  signerEmail?: string;
  signerName?: string;
  /** Defaults to `signer`. `viewer` and `cc` sign nothing. */
  role?: SignerRole;
  /** Step in a sequential envelope, from 1. Defaults to 1. */
  stepOrder?: number;
  /**
   * The `key` of the signer group (`CreateEnvelopeInput.groups`) this signer
   * is a member of. A member's role must be `signer`, and all members of one
   * group share one `stepOrder`.
   */
  group?: string;
  /**
   * `embedded`: no request or reminder email goes to this signer; make their
   * link with `createEmbeddedLink`. Only for a signer given by email, with the
   * role `signer`, and only from an OAuth client holding `docsign:embed`.
   */
  deliverBy?: SignerDelivery;
  /** At least one; the API rejects a signer with none. */
  placements: Placement[];
  /**
   * Boxes this signer fills in before signing. Only for a `signer` with a
   * signature placement; at most 100 placements and fields for a signer and
   * 200 for the envelope. The API refuses them (`fillable_fields_disabled`)
   * where fill-in fields are not turned on.
   */
  fields?: FillInField[];
}

/**
 * A group of an envelope's signers of which any `threshold` must sign ("any 2
 * of these 3"). The document completes when every signer in no group has
 * signed and every group has reached its threshold.
 */
export interface SignerGroupInput {
  /** Ties signers to this group inside the request (`SignerInput.group`). Not stored. */
  key: string;
  /** Shown to signers and in the proof. One line, at most 100 characters, unique in the envelope. */
  name: string;
  /** How many members must sign: at least 1, at most the number of members. */
  threshold: number;
}

/** A signer group as read back. Present only on an envelope that has one. */
export interface EnvelopeGroup {
  id: string;
  name: string;
  threshold: number;
  /** How many members the group was created with. */
  size: number;
  /** How many members have signed so far. */
  signed: number;
  stepOrder: number;
  /**
   * `met`: the threshold was reached; members who had not answered are now
   * `not_needed`. `failed`: too few members can still sign, so the envelope
   * can never complete; it stays `active` until it is voided or expires.
   */
  status: 'open' | 'met' | 'failed';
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
  /** The signer group this signer is a member of. Present only on an envelope that has groups. */
  groupId?: string | null;
  /** How this signer is asked. Absent from servers without embedded signing. */
  deliverBy?: SignerDelivery;
  /** Present on `get`; absent on the response to `createEnvelope`. */
  /**
   * A signer's fill-in fields are read back here too, among the placements,
   * with the `type` `text` or `checkbox`.
   */
  placements?: (Omit<Placement, 'type'> & {
    id: string;
    signerId: string;
    type?: PlacementType | FillInFieldType;
  })[];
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
  /** Present only when the envelope has signer groups. */
  groups?: EnvelopeGroup[];
  /**
   * Notes the server keeps on the envelope. One started with `useTemplate`
   * has `templateId` here: a note of where it came from, not a link.
   */
  metadata?: Record<string, unknown>;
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
  /** Signer groups: any `threshold` of a group's members must sign. At most 5, each of 2 to 20 members. */
  groups?: SignerGroupInput[];
  /**
   * `false`: no embedded signing link can ever be made for this envelope.
   * Cannot be combined with a signer whose `deliverBy` is `embedded`.
   */
  allowEmbeddedSigning?: boolean;
  /** 1–365. The server's default (30) applies when omitted. */
  expiresInDays?: number;
}

export interface CreateEmbeddedLinkInput {
  /**
   * Where the signing page sends the signer afterwards. `https`, and on the
   * origin of one of your OAuth client's registered redirect URIs. It comes
   * back with `event` (`signed`, `declined` or `expired`) and `envelopeId`
   * set. It proves nothing: anyone can open it. Learn the outcome from the
   * `signer.signed` / `signer.rejected` webhook, or by reading the envelope.
   */
  returnUrl?: string;
  /** How long the link works: 30 to 900 seconds, default 300. Never past the envelope's expiry. */
  expiresInSeconds?: number;
}

/**
 * A short-lived signing link for one signer. `url` is that signer's whole
 * credential until it expires or they answer: send their browser there (a
 * top-level navigation; the page refuses to be framed) and keep it out of
 * logs, analytics and caches.
 */
export interface EmbeddedLink {
  envelopeId: string;
  signerId: string;
  url: string;
  expiresAt: string;
  returnUrl: string | null;
}

/**
 * What happened for one signer when the owner asked for reminders.
 *
 * - `reminded`: a reminder email was sent.
 * - `not_waiting`: signed, declined, not asked yet, or not a signer.
 * - `too_soon`: notified or reminded too recently (the server leaves a signer alone for 24 hours).
 * - `signer_limit`: this signer has had every reminder they get for this envelope.
 * - `envelope_limit`: the envelope has had every owner reminder it gets today.
 * - `no_email`: the signer was added without an email address; a reminder is an email.
 * - `embedded_only`: the signer is reached through an embedded link only (`deliverBy: 'embedded'`).
 * - `failed`: the reminder was not sent, or the mail provider did not confirm it in time.
 */
export type RemindSignerResult =
  | 'reminded'
  | 'not_waiting'
  | 'too_soon'
  | 'signer_limit'
  | 'envelope_limit'
  | 'no_email'
  | 'embedded_only'
  | 'failed'
  | (string & {});

/** The answer of `remind`: how many reminders were sent, and what happened for each signer considered. */
export interface RemindResult {
  envelopeId: string;
  /** How many signers got a reminder. 0 is an answer, not an error. */
  reminded: number;
  signers: { signerId: string; result: RemindSignerResult }[];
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

/** The Certificate of Completion, as `getCertificate` returns it. */
export interface CertificateDownload {
  /** The PDF. */
  bytes: Uint8Array;
  /** The name the server gave it, or `certificate-of-completion-<id>.pdf`. Not safe to use as a path as it is. */
  filename: string;
  /** `application/pdf`. */
  contentType: string;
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
  /** How they signed. `null` when no signature of theirs checks. Absent from older servers. */
  assurance?: SignerAssurance | null;
  /**
   * Only when `assurance` is `embedded_sender_vouched`: the sender who vouches
   * for who this signer was. BKey did not identify them.
   */
  identifiedBy?: string;
  /** Only then: "Identified by <sender>, not by BKey". Show it wherever you show this signer. */
  identityStatement?: string;
  /** The name of the signer group this signer is a member of, if any. */
  group?: string;
}

/** A signer group as the public check reports it, counted from the signatures that check. */
export interface VerifiedGroup {
  name: string;
  threshold: number;
  size: number;
  /** Whether at least `threshold` members' signatures check. */
  met: boolean;
  /** Names of the members whose signature checks. */
  signed: string[];
  /** The members who are not signers of this document, and why. */
  notSigned: { name: string | null; outcome: 'not_needed' | 'declined' | 'did_not_sign' }[];
  /** One line for a person: "2 of 3 required; 2 signed (Ada and Ben)". */
  summary: string;
}

export interface VerificationResult {
  /**
   * True when the envelope completed, every signer in no group signed, every
   * signer group reached its threshold, and every signature present checks now.
   */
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
  /** Present only when the envelope had signer groups. */
  groups?: VerifiedGroup[];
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
   * input and the server replays its first response instead of acting twice,
   * if that response was a success. After an error the key is free again.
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
  /** Signer groups; a signer joins one by `group: <key>`. See `SignerGroupInput`. */
  groups?: SignerGroupInput[];
  /** See `CreateEnvelopeInput.allowEmbeddedSigning`. */
  allowEmbeddedSigning?: boolean;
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

// ─── Templates ───────────────────────────────────────────────────────

export type TemplateStatus = 'active' | 'archived';

/** A place in a template that a person fills when it is used, such as "Tenant". */
export interface TemplateRole {
  id: string;
  /** The handle `useTemplate` fills: 1 to 64 of a-z, 0-9, "_" and "-". */
  key: string;
  /** What the sender sees, such as "Tenant". */
  name: string;
  role: SignerRole;
  stepOrder: number;
}

/** A mark a role's person makes, placed as a `Placement` is. */
export interface TemplateField {
  id: string;
  /** The `key` of the role this field belongs to. */
  roleKey: string;
  pageNumber: number;
  x: number;
  y: number;
  width: number;
  height: number;
  type: string;
  required: boolean;
  label: string | null;
  options: Record<string, unknown> | null;
}

/** A template as `listTemplates` returns it: without its roles and fields. */
export interface TemplateSummary {
  id: string;
  ownerDid: string;
  name: string;
  description: string | null;
  /** The uploaded document the template is for. */
  documentId: string;
  signingOrder: SigningOrder;
  /** Days until an envelope made from it expires, when the use does not say. */
  defaultExpiryDays: number | null;
  /** The envelope's description, when the use gives no `message`. */
  defaultMessage: string | null;
  status: TemplateStatus;
  /** `native`: made here. `import`: brought in from another product. */
  source: 'native' | 'import' | (string & {});
  createdAt: string;
  updatedAt: string;
}

export interface Template extends TemplateSummary {
  roles: TemplateRole[];
  fields: TemplateField[];
}

export interface TemplateRoleInput {
  /** 1 to 64 of a-z, 0-9, "_" and "-", starting with a letter or digit. Unique in the template. */
  key: string;
  /** 1 to 200 characters. */
  name: string;
  /** Defaults to `signer`. */
  role?: SignerRole;
  /** 1 to 50; defaults to 1. In a sequential template the signer steps run 1, 2, 3 with none skipped. */
  stepOrder?: number;
}

export interface TemplateFieldInput {
  /** The `key` of a role of the same template. */
  roleKey: string;
  /** 1-based, and no later than the document's last page. */
  pageNumber: number;
  x: number;
  y: number;
  width: number;
  height: number;
  /** Defaults to `signature`. */
  type?: PlacementType;
  /** Defaults to true. Every type the server takes today refuses `false`. */
  required?: boolean;
  label?: string | null;
  /** Every type the server takes today refuses options. */
  options?: Record<string, unknown> | null;
}

export interface CreateTemplateInput {
  /** Id returned by `uploadDocument`. */
  documentId: string;
  /** 1 to 200 characters. */
  name: string;
  /** Up to 2000 characters. */
  description?: string | null;
  /** Defaults to `parallel`. */
  signingOrder?: SigningOrder;
  /** 1 to 365. */
  defaultExpiryDays?: number | null;
  /** Up to 2000 characters. */
  defaultMessage?: string | null;
  /** 1 to 20. */
  roles: TemplateRoleInput[];
  /** 1 to 200. */
  fields: TemplateFieldInput[];
}

/**
 * Every member is optional; one left out is not changed, and `null` clears
 * `description`, `defaultExpiryDays` or `defaultMessage`. `roles` and `fields`
 * are replaced together: send both or neither.
 */
export interface UpdateTemplateInput {
  name?: string;
  description?: string | null;
  signingOrder?: SigningOrder;
  defaultExpiryDays?: number | null;
  defaultMessage?: string | null;
  roles?: TemplateRoleInput[];
  fields?: TemplateFieldInput[];
}

export interface ListTemplatesParams {
  status?: TemplateStatus;
  /** 1 to 100; the server's default is 50. */
  limit?: number;
}

/** Who fills one role. One of `signerDid` or `signerEmail`. */
export interface TemplateRecipient {
  roleKey: string;
  signerDid?: string | null;
  signerEmail?: string | null;
  /** Defaults to the role's name. */
  name?: string | null;
}

export interface UseTemplateInput {
  /** Defaults to the template's name. 1 to 500 characters. */
  title?: string;
  /** One for every signer role; a viewer or cc role nobody fills is left out. Each role once. */
  recipients: TemplateRecipient[];
  /** The envelope's description. Defaults to the template's `defaultMessage`. */
  message?: string;
  /** 1 to 365. Defaults to the template's `defaultExpiryDays`. */
  expiresInDays?: number;
  /** `true` also sends the envelope. Defaults to false: a draft, and nobody is asked. */
  activate?: boolean;
}

export interface TemplateArchiveResult {
  id: string;
  status: TemplateStatus;
}

export interface TemplateDeleteResult {
  id: string;
  deleted: true;
}

// ── Bulk send ────────────────────────────────────────────────────────

/**
 * The limits of one bulk send: at most `maxRows` rows and at most
 * `maxBodyBytes` of JSON, whichever the list reaches first.
 */
export const BULK_SEND_LIMITS = { maxRows: 500, maxBodyBytes: 4 * 1024 * 1024 } as const;

export type BulkSendStatus = 'processing' | 'completed' | 'canceled' | (string & {});
/**
 * The three states a row has. A row stopped by a cancel is `failed` with the
 * `failureReason` `canceled` (`BULK_SEND_ROW_CANCELED`): there is no fourth
 * state, and `getBulkSend({ status: 'failed' })` lists those rows too.
 */
export type BulkSendRowStatus = 'pending' | 'sent' | 'failed';

/** The `failureReason` of a row a cancel stopped before it was sent. */
export const BULK_SEND_ROW_CANCELED = 'canceled';

/** A `TemplateRecipient` whose `roleKey` may be left out when the template has exactly one role. */
export type BulkSendRecipient = Omit<TemplateRecipient, 'roleKey'> & { roleKey?: string };

/** One row of the list: the people of one envelope. */
export interface BulkSendRowInput {
  /** 1 to 20, as for `useTemplate`. */
  recipients: BulkSendRecipient[];
  /** Replaces the bulk send's `message` for this row. At most 2000 characters. */
  message?: string;
}

export interface BulkSendInput {
  /** What every envelope starts with, as in `UseTemplateInput`. */
  title?: string;
  message?: string;
  expiresInDays?: number;
  /**
   * `false` (the default): one row with a problem and nothing is queued.
   * `true`: the rows with a problem are recorded as `failed` and the rest are sent.
   */
  skipInvalid?: boolean;
  /** 1 to `BULK_SEND_LIMITS.maxRows`. Two rows naming the same people in the same roles are refused. */
  rows: BulkSendRowInput[];
}

/** Why one row cannot be sent. `role` is null when the problem is the row's, not one person's. */
export interface BulkSendRowProblem {
  /** The row's place in `rows`, from 0. */
  rowIndex: number;
  role: string | null;
  reason: string;
}

export interface BulkSendCounts {
  pending: number;
  sent: number;
  /** Rows in the state `failed` that were tried and refused, or recorded as invalid under `skipInvalid`. */
  failed: number;
  /** Rows in the state `failed` whose reason is `canceled`: stopped by `cancelBulkSend` before they were sent. Not in `failed` above. */
  canceled: number;
}

export interface BulkSend {
  id: string;
  templateId: string;
  status: BulkSendStatus;
  title: string | null;
  message: string | null;
  expiresInDays: number | null;
  totalRows: number;
  acceptedRows: number;
  counts: BulkSendCounts;
  createdAt: string;
  canceledAt: string | null;
  completedAt: string | null;
}

/** A bulk send as `bulkSend` returns it. `skipped` is empty unless `skipInvalid` was given. */
export interface BulkSendCreated extends BulkSend {
  skipped: BulkSendRowProblem[];
}

export interface BulkSendRow {
  rowIndex: number;
  status: BulkSendRowStatus;
  recipients: TemplateRecipient[];
  message: string | null;
  /** The envelope made for the row; null until the row is `sent`. */
  envelopeId: string | null;
  /** Why a `failed` row was not sent; `canceled` for one a cancel stopped. */
  failureReason: string | null;
}

/** A bulk send with one page of its rows, in list order. */
export interface BulkSendDetail extends BulkSend {
  rows: BulkSendRow[];
  /** Pass as `after` for the next page; null on the last. */
  nextAfter: number | null;
}

export interface GetBulkSendParams {
  /** Only rows in this state. `failed` includes the rows a cancel stopped. */
  status?: BulkSendRowStatus;
  /** The last row index already read. */
  after?: number;
  /** 1 to 200; the server's default is 100. */
  limit?: number;
}
