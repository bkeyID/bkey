// copyright © 2025-2026 bkey inc. all rights reserved.

import { randomUUID } from 'node:crypto';
import type {
  AuditEvent,
  CertificateDownload,
  CreateEmbeddedLinkInput,
  CreateEnvelopeInput,
  CreateTemplateInput,
  DocSigningCallOptions,
  DocSigningDocument,
  DocSigningPage,
  DocSigningWriteOptions,
  DocumentDownload,
  EmbeddedLink,
  Envelope,
  ListEnvelopesParams,
  ListTemplatesParams,
  Placement,
  RemindResult,
  SendForSignatureInput,
  SendForSignatureResult,
  SignerInput,
  SignerShorthand,
  SigningOrder,
  Template,
  TemplateArchiveResult,
  TemplateDeleteResult,
  BulkSend,
  BulkSendCreated,
  BulkSendDetail,
  BulkSendInput,
  BulkSendRowProblem,
  GetBulkSendParams,
  TemplateSummary,
  UpdateTemplateInput,
  UploadDocumentInput,
  UseTemplateInput,
  VerificationResult,
  WaitForCompletionOptions,
} from './doc-signing-types.js';
import { BULK_SEND_LIMITS } from './doc-signing-types.js';
import { fillInFieldsProblem } from './doc-signing-fields.js';

// ─── Errors ──────────────────────────────────────────────────────────

/**
 * `code` of a `DocSigningError`. The first group is the API's own error code;
 * the second is raised by the SDK when no API answer was read.
 */
export type DocSigningErrorCode =
  | 'invalid_argument'
  | 'unauthenticated'
  | 'permission_denied'
  | 'not_found'
  | 'already_exists'
  | 'resource_exhausted'
  | 'failed_precondition'
  | 'unavailable'
  | 'internal'
  | 'network'
  | 'timeout'
  | 'aborted';

/**
 * A finer reading of `code`, for the cases a caller usually branches on.
 * The API sends its own `error.reason` on some routes and that always wins;
 * for document signing it sends none today, so the SDK reads the reason from
 * the error message. Treat it as a hint: `code` is the stable part.
 */
export type DocSigningErrorReason =
  | 'envelope_not_found'
  | 'document_not_found'
  | 'not_completed'
  | 'not_authorized'
  | 'not_pdf'
  | 'file_too_large'
  | 'too_many_pages'
  | 'account_inactive'
  | 'participant_inactive'
  | 'duplicate_signers'
  | 'document_not_active'
  | 'not_draft'
  | 'no_signers'
  | 'already_completed'
  | 'document_in_use'
  | 'idempotency_in_progress'
  | 'invalid_idempotency_key'
  | 'invalid_response'
  | 'placements_required'
  // Signer groups: sent by the API as `error.reason` when creating an envelope.
  | 'quorum_disabled'
  | 'quorum_too_many_groups'
  | 'quorum_duplicate_group'
  | 'quorum_unknown_group'
  | 'quorum_member_not_signer'
  | 'quorum_group_size'
  | 'quorum_threshold'
  | 'quorum_group_step'
  /** `waitForCompletion`: a signer group can no longer reach its threshold. */
  | 'group_threshold_unreachable'
  // Embedded signing: sent by the API as `error.reason`.
  | 'embedded_signing_disabled'
  | 'oauth_client_required'
  | 'signer_not_found'
  | 'envelope_not_active'
  | 'embedded_signing_not_allowed'
  | 'signer_not_waiting'
  | 'signer_has_account'
  | 'signer_not_embeddable'
  | 'return_url_invalid'
  | 'return_url_not_allowed'
  // Templates. The last four are sent by the API as `error.reason`.
  | 'template_not_found'
  | 'template_archived'
  | 'template_limit'
  | 'template_step_gap'
  | 'template_already_imported'
  // Fill-in fields: refused here before any request, and by the API where they are off.
  | 'invalid_fields'
  | 'fillable_fields_disabled'
  // Bulk send. The last two are sent by the API as `error.reason`.
  | 'bulk_send_disabled'
  | 'bulk_send_not_found'
  | 'bulk_send_rows_invalid'
  | 'bulk_send_daily_cap'
  | (string & {});

const REASON_BY_MESSAGE: readonly (readonly [string, DocSigningErrorReason])[] = [
  ['envelope not found', 'envelope_not_found'],
  ['template not found', 'template_not_found'],
  ['bulk send not found', 'bulk_send_not_found'],
  ['bulk send is disabled', 'bulk_send_disabled'],
  // Before 'document not found': the public verify route's 404.
  ['completed document not found', 'not_completed'],
  ['document not found', 'document_not_found'],
  ['envelope is not completed', 'not_completed'],
  ['not authorized', 'not_authorized'],
  ['only pdf files', 'not_pdf'],
  ['exceeds maximum size', 'file_too_large'],
  ['exceeds maximum of', 'too_many_pages'],
  ['participant account', 'participant_inactive'],
  ['account is not active', 'account_inactive'],
  ['account deletion', 'account_inactive'],
  ['duplicate signer', 'duplicate_signers'],
  ['upload is not active', 'document_not_active'],
  ['only activate draft', 'not_draft'],
  ['only update draft', 'not_draft'],
  ['no signers', 'no_signers'],
  ['cannot void a completed', 'already_completed'],
  ['active envelopes', 'document_in_use'],
  ['duplicate request in progress', 'idempotency_in_progress'],
  ['idempotency key must be', 'invalid_idempotency_key'],
];

const CODE_BY_STATUS: Record<number, DocSigningErrorCode> = {
  400: 'invalid_argument',
  401: 'unauthenticated',
  403: 'permission_denied',
  404: 'not_found',
  409: 'already_exists',
  412: 'failed_precondition',
  413: 'invalid_argument',
  429: 'resource_exhausted',
  503: 'unavailable',
};

const API_CODES = new Set<string>([
  'invalid_argument',
  'unauthenticated',
  'permission_denied',
  'not_found',
  'already_exists',
  'resource_exhausted',
  'failed_precondition',
  'unavailable',
  'internal',
]);

/** Any failure of a document-signing call. */
export class DocSigningError extends Error {
  readonly code: DocSigningErrorCode;
  /** HTTP status, or 0 when no response was read. */
  readonly status: number;
  readonly reason: DocSigningErrorReason | undefined;
  /** Seconds the server asked the caller to wait (HTTP 429), when it said. */
  readonly retryAfterSeconds: number | undefined;
  /** With the reason `bulk_send_rows_invalid`: the rows that cannot be sent, and why. */
  readonly problems: BulkSendRowProblem[] | undefined;

  constructor(
    code: DocSigningErrorCode,
    message: string,
    opts: {
      status?: number;
      reason?: string;
      retryAfterSeconds?: number;
      cause?: unknown;
      problems?: BulkSendRowProblem[];
    } = {},
  ) {
    super(message, opts.cause === undefined ? undefined : { cause: opts.cause });
    this.name = 'DocSigningError';
    this.code = code;
    this.status = opts.status ?? 0;
    this.reason = opts.reason;
    this.retryAfterSeconds = opts.retryAfterSeconds;
    this.problems = opts.problems;
  }

  /** True when the same call may succeed if simply repeated later. */
  get retryable(): boolean {
    // Switched off for the deployment, and capped for 24 hours: not soon.
    if (this.reason === 'bulk_send_disabled' || this.reason === 'bulk_send_daily_cap') return false;
    return (
      this.code === 'network' ||
      this.code === 'timeout' ||
      this.code === 'unavailable' ||
      this.code === 'resource_exhausted' ||
      this.code === 'internal' ||
      this.reason === 'idempotency_in_progress'
    );
  }
}

/** `waitForCompletion` ran out of time. `envelope` is the last one read, if any. */
export class DocSigningTimeoutError extends DocSigningError {
  readonly envelope: Envelope | undefined;

  constructor(message: string, envelope?: Envelope) {
    super('timeout', message);
    this.name = 'DocSigningTimeoutError';
    this.envelope = envelope;
  }
}

/**
 * The envelope will not be completed: it was voided, expired or failed, or a
 * signer group can no longer reach its threshold (`reason`
 * `group_threshold_unreachable`; the envelope then stays `active` until its
 * owner voids it or it expires).
 */
export class DocSigningIncompleteError extends DocSigningError {
  readonly envelope: Envelope;

  constructor(envelope: Envelope) {
    const failedGroup =
      envelope.status === 'active'
        ? envelope.groups?.find((group) => group.status === 'failed')
        : undefined;
    super(
      'failed_precondition',
      failedGroup
        ? `Envelope ${envelope.id} cannot be completed: the signer group "${failedGroup.name}" can no longer reach its threshold`
        : `Envelope ${envelope.id} ended as ${envelope.status}`,
      { reason: failedGroup ? 'group_threshold_unreachable' : `envelope_${envelope.status}` },
    );
    this.name = 'DocSigningIncompleteError';
    this.envelope = envelope;
  }
}

/** Build the error for a non-2xx response. Exported for tests. */
export function docSigningErrorFromResponse(
  status: number,
  body: unknown,
  retryAfterHeader?: string | null,
): DocSigningError {
  const err =
    body && typeof body === 'object' ? (body as { error?: unknown; message?: unknown }) : {};
  const detail =
    err.error && typeof err.error === 'object'
      ? (err.error as { code?: unknown; message?: unknown; reason?: unknown })
      : {};
  const message =
    typeof detail.message === 'string'
      ? detail.message
      : typeof err.message === 'string'
        ? err.message
        : `HTTP ${status}`;
  const code: DocSigningErrorCode =
    typeof detail.code === 'string' && API_CODES.has(detail.code)
      ? (detail.code as DocSigningErrorCode)
      : (CODE_BY_STATUS[status] ?? (status >= 500 ? 'internal' : 'invalid_argument'));
  const lower = message.toLowerCase();
  const reason =
    typeof detail.reason === 'string'
      ? detail.reason
      : REASON_BY_MESSAGE.find(([needle]) => lower.includes(needle))?.[1];
  const retryAfter = retryAfterHeader ? Number(retryAfterHeader) : NaN;
  return new DocSigningError(code, message, {
    status,
    reason,
    retryAfterSeconds: Number.isFinite(retryAfter) && retryAfter >= 0 ? retryAfter : undefined,
    problems: rowProblems((body as { problems?: unknown } | null)?.problems),
  });
}

/** The per-row problems beside a refused bulk send; anything malformed is left out. */
function rowProblems(raw: unknown): BulkSendRowProblem[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  return raw
    .filter(
      (p): p is BulkSendRowProblem =>
        !!p && typeof p === 'object' && Number.isInteger(p.rowIndex) && typeof p.reason === 'string',
    )
    .map((p) => ({ rowIndex: p.rowIndex, role: typeof p.role === 'string' ? p.role : null, reason: p.reason }));
}

/**
 * The error for a failed attempt to get an access token. Only a refusal is
 * `unauthenticated`: a token endpoint that could not be reached, timed out or
 * is failing says nothing about the credentials, and must stay retryable, or
 * one dropped connection while a token is renewed would end a long wait.
 */
export function tokenError(cause: unknown): DocSigningError {
  const message = cause instanceof Error ? cause.message : 'Could not obtain an access token';
  const status =
    cause && typeof (cause as { status?: unknown }).status === 'number'
      ? (cause as { status: number }).status
      : undefined;
  if (status !== undefined) {
    const code: DocSigningErrorCode =
      status === 429 ? 'resource_exhausted' : status >= 500 ? 'unavailable' : 'unauthenticated';
    return new DocSigningError(code, message, { status, cause });
  }
  const name = cause instanceof Error ? cause.name : '';
  if (name === 'TimeoutError' || name === 'AbortError') {
    return new DocSigningError('timeout', `No answer from the token endpoint in time`, { cause });
  }
  // The client's own "No access token" / "No refresh token": nothing to retry.
  if (cause instanceof Error && name === 'Error') {
    return new DocSigningError('unauthenticated', message, { cause });
  }
  // fetch's TypeError, or a body that was not JSON (a gateway's error page).
  return new DocSigningError('network', `Could not obtain an access token: ${message}`, { cause });
}

// ─── Helpers ─────────────────────────────────────────────────────────

const DEFAULT_TIMEOUT_MS = 30_000;
/** `waitForCompletion` never polls more often than this. */
export const MIN_POLL_INTERVAL_MS = 500;
const UPLOAD_TIMEOUT_MS = 120_000;
/** The upload route's request-body limit (JSON with the PDF as base64). */
const MAX_UPLOAD_BODY_BYTES = 20 * 1024 * 1024;
const IDEMPOTENCY_KEY = /^[\x20-\x7e]{1,128}$/;
/** Room left for the `:upload` / `:create` / `:send` suffixes of `sendForSignature`. */
const MAX_COMPOSITE_KEY_LENGTH = 120;

/**
 * Check an idempotency key that several requests will each derive their own
 * key from, by adding a suffix of up to 8 characters (`:upload`, `:create`).
 * Throws before anything is sent: a key that only the second request refuses
 * would leave the first one done. `label` names the key in the message.
 */
export function assertCompositeIdempotencyKey(key: string | undefined, label: string): void {
  // '' is checked too: it would otherwise become ':upload', a valid key
  // shared by every call that also passed ''.
  if (key !== undefined && (!IDEMPOTENCY_KEY.test(key) || key.length > MAX_COMPOSITE_KEY_LENGTH)) {
    throw new DocSigningError(
      'invalid_argument',
      `${label} must be 1-${MAX_COMPOSITE_KEY_LENGTH} printable ASCII characters`,
      { reason: 'invalid_idempotency_key' },
    );
  }
}

/** How many default boxes fit on a page without touching: 2 columns of 10. */
export const MAX_DEFAULT_PLACEMENTS = 20;

/**
 * The default box for the `index`-th signer: the last page, two columns,
 * stacked upwards from the bottom. Good enough to send a document without
 * laying it out; pass `placements` to put the marks where they belong.
 *
 * No two boxes overlap. Past `MAX_DEFAULT_PLACEMENTS` there is no room left
 * and this throws: such a signer needs explicit `placements`.
 */
export function defaultPlacement(index: number, pageCount: number): Placement {
  if (!Number.isInteger(index) || index < 0 || index >= MAX_DEFAULT_PLACEMENTS) {
    throw new DocSigningError(
      'invalid_argument',
      `Default signature boxes fit ${MAX_DEFAULT_PLACEMENTS} signers; give signer ${index + 1} explicit placements`,
      { reason: 'placements_required' },
    );
  }
  const row = Math.floor(index / 2);
  return {
    pageNumber: Math.max(1, pageCount),
    x: index % 2 === 0 ? 0.08 : 0.56,
    y: Number((0.84 - row * 0.09).toFixed(2)),
    width: 0.36,
    height: 0.07,
    type: 'signature',
  };
}

/** Refuse fill-in fields the API is certain to refuse, before anything is sent. */
function assertFillInFields(signers: readonly (SignerShorthand | SignerInput)[]): void {
  const problem = Array.isArray(signers) ? fillInFieldsProblem(signers) : null;
  if (problem) throw new DocSigningError('invalid_argument', problem, { reason: 'invalid_fields' });
}

function hasPlacements(signer: SignerShorthand): boolean {
  return typeof signer !== 'string' && (signer.placements?.length ?? 0) > 0;
}

/**
 * In a sequential envelope, a signer given without a `stepOrder` signs in list
 * order. Left out, the server gives every such signer step 1, and they would
 * all be asked at once.
 *
 * The members of a signer group are asked together and must share one step:
 * a member without a `stepOrder` gets the step of the group's first member.
 *
 * Steps are counted by turn, not by position in the list: a signer in no
 * group is one turn, and a group is one turn however many members it has,
 * taken where its first member stands. So the steps given here run 1, 2, 3
 * with none left empty. The server moves from a finished step to the next
 * number and asks whoever holds it: a number nobody holds would leave the
 * envelope waiting until it expires. With no group this is the position in
 * the list, as it always was.
 */
function normalizeSigners(
  signers: SignerShorthand[],
  pageCount: number,
  signingOrder?: SigningOrder,
): SignerInput[] {
  const groupStep = new Map<string, number>();
  let turns = 0;
  return signers.map((signer, index) => {
    const base =
      typeof signer === 'string'
        ? signer.startsWith('did:')
          ? { signerDid: signer }
          : { signerEmail: signer }
        : signer;
    const placements =
      'placements' in base && base.placements && base.placements.length > 0
        ? base.placements
        : [defaultPlacement(index, pageCount)];
    const group = 'group' in base ? base.group : undefined;
    const known = group !== undefined ? groupStep.get(group) : undefined;
    // A later member of a group already seen takes no turn of their own.
    if (known === undefined) turns += 1;
    const step = base.stepOrder ?? known ?? turns;
    if (group !== undefined && known === undefined) groupStep.set(group, step);
    const ordered =
      signingOrder === 'sequential' && base.stepOrder === undefined ? { stepOrder: step } : {};
    return { ...base, ...ordered, placements };
  });
}

function toBytes(file: Uint8Array | ArrayBuffer): Uint8Array {
  return file instanceof Uint8Array ? file : new Uint8Array(file);
}

/**
 * Settle with `promise`, or reject as `aborted` the moment `signal` fires.
 * The token fetch takes no signal of its own; this stops waiting for it.
 */
function abortable<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new DocSigningError('aborted', 'The request was aborted'));
    if (signal.aborted) {
      // Still observe the promise, so a later rejection is not unhandled.
      promise.catch(() => undefined);
      onAbort();
      return;
    }
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
  });
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DocSigningError('aborted', 'The wait was aborted'));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DocSigningError('aborted', 'The wait was aborted'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/** What the document-signing client needs from the `BKey` client that owns it. */
export interface DocSigningTransport {
  baseUrl: string;
  getToken: () => Promise<string>;
}

// ─── Client ──────────────────────────────────────────────────────────

/**
 * Document signing: send a PDF to people for signature and follow it to
 * completion. Reached as `bkey.docSigning`.
 *
 * Nothing here signs anything. Each signer approves on their own phone, with
 * a key that never leaves it; this client only asks and reads the result.
 *
 * @example
 * ```ts
 * const { envelope } = await bkey.docSigning.sendForSignature({
 *   file: await readFile('nda.pdf'),
 *   filename: 'nda.pdf',
 *   signers: ['alex@example.com'],
 * });
 * const done = await bkey.docSigning.waitForCompletion(envelope.id);
 * ```
 */
export class DocSigningClient {
  constructor(private readonly transport: DocSigningTransport) {}

  // ── Documents ──────────────────────────────────────────────────────

  /** Upload a PDF. `POST /v1/doc-signing/documents` */
  async uploadDocument(
    input: UploadDocumentInput,
    opts: DocSigningWriteOptions = {},
  ): Promise<DocSigningDocument> {
    const body = JSON.stringify({
      file: Buffer.from(toBytes(input.file)).toString('base64'),
      filename: input.filename,
      mimetype: input.mimetype ?? 'application/pdf',
    });
    if (Buffer.byteLength(body) > MAX_UPLOAD_BODY_BYTES) {
      throw new DocSigningError(
        'invalid_argument',
        'The file is too large to upload: the request is limited to 20 MB, about 15 MB of PDF',
        { reason: 'file_too_large' },
      );
    }
    return (await this.request('POST', '/documents', {
      rawBody: body,
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs ?? UPLOAD_TIMEOUT_MS,
    })) as DocSigningDocument;
  }

  // ── Envelopes ──────────────────────────────────────────────────────

  /** Create a draft envelope. Nobody is notified until `send`. `POST /v1/doc-signing/envelopes` */
  async createEnvelope(
    input: CreateEnvelopeInput,
    opts: DocSigningWriteOptions = {},
  ): Promise<Envelope> {
    assertFillInFields(input.signers);
    return (await this.request('POST', '/envelopes', {
      body: input,
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    })) as Envelope;
  }

  /**
   * Send a draft envelope: each signer is asked to sign, by push to their
   * phone and by email. `POST /v1/doc-signing/envelopes/:id/activate`
   */
  async send(id: string, opts: DocSigningWriteOptions = {}): Promise<Envelope> {
    return (await this.request('POST', `/envelopes/${encodeURIComponent(id)}/activate`, {
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    })) as Envelope;
  }

  /** Read an envelope with its signers and placements. `GET /v1/doc-signing/envelopes/:id` */
  async get(id: string, opts: DocSigningCallOptions = {}): Promise<Envelope> {
    return (await this.request('GET', `/envelopes/${encodeURIComponent(id)}`, {
      auth: true,
      ...opts,
    })) as Envelope;
  }

  /** The caller's envelopes, newest first. `GET /v1/doc-signing/envelopes` */
  async list(
    params: ListEnvelopesParams = {},
    opts: DocSigningCallOptions = {},
  ): Promise<DocSigningPage<Envelope>> {
    const query = new URLSearchParams();
    if (params.status) query.set('status', params.status);
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    const qs = query.toString();
    const res = await this.request('GET', `/envelopes${qs ? `?${qs}` : ''}`, {
      auth: true,
      ...opts,
    });
    // Today the API answers with a bare array. The object form is read too so
    // that a cursor can arrive without a new SDK release.
    if (Array.isArray(res)) return { items: res as Envelope[], nextCursor: null };
    const page = (res ?? {}) as { items?: unknown; nextCursor?: unknown };
    return {
      items: Array.isArray(page.items) ? (page.items as Envelope[]) : [],
      nextCursor: typeof page.nextCursor === 'string' ? page.nextCursor : null,
    };
  }

  /**
   * Cancel an envelope that is not completed. Signers can no longer sign it.
   * `POST /v1/doc-signing/envelopes/:id/void`
   */
  async void(
    id: string,
    opts: DocSigningWriteOptions & { reason?: string } = {},
  ): Promise<void> {
    await this.request('POST', `/envelopes/${encodeURIComponent(id)}/void`, {
      body: opts.reason ? { reason: opts.reason } : {},
      auth: true,
      expectBody: false,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    });
  }

  /**
   * Ask the signers who have not answered again, by email. Only the envelope's
   * owner may, and only while it is out for signature (`active`); the token
   * needs `docsign:send`. Pass `signerId` to remind one signer, or nothing to
   * remind everyone who is waiting.
   * `POST /v1/doc-signing/envelopes/:id/remind`
   *
   * Resolves whenever the envelope could be reminded at all, also when nobody
   * was: `reminded` is the count and `signers` says why for each one (see
   * `RemindSignerResult`). The server limits reminders per signer and per
   * envelope; those show up as results, not as errors.
   */
  async remind(
    id: string,
    opts: DocSigningWriteOptions & { signerId?: string } = {},
  ): Promise<RemindResult> {
    return (await this.request('POST', `/envelopes/${encodeURIComponent(id)}/remind`, {
      // The route's body is optional: none reminds every waiting signer.
      body: opts.signerId === undefined ? undefined : { signerId: opts.signerId },
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    })) as RemindResult;
  }

  /**
   * Every recorded event, newest first, as the API returns them. (The CLI's
   * `bkey docsign audit` reverses this and prints oldest first.)
   * `GET /v1/doc-signing/envelopes/:id/audit`
   */
  async auditTrail(id: string, opts: DocSigningCallOptions = {}): Promise<AuditEvent[]> {
    return (await this.request('GET', `/envelopes/${encodeURIComponent(id)}/audit`, {
      auth: true,
      ...opts,
    })) as AuditEvent[];
  }

  /**
   * A short-lived link to the envelope's PDF **as it was uploaded**. The API
   * has no route for the signed copy yet; that one reaches the owner and the
   * signers by email on completion.
   * `GET /v1/doc-signing/envelopes/:id/document-url`
   */
  async downloadUrl(id: string, opts: DocSigningCallOptions = {}): Promise<DocumentDownload> {
    return (await this.request('GET', `/envelopes/${encodeURIComponent(id)}/document-url`, {
      auth: true,
      ...opts,
    })) as DocumentDownload;
  }

  /**
   * The Certificate of Completion: a separate PDF saying how a completed
   * envelope was signed. It is made when asked for and is not the signed
   * document. The token needs `docsign:read`.
   * `GET /v1/doc-signing/envelopes/:id/certificate`
   *
   * The owner and every recipient with an account may read it, and it differs by
   * reader: the owner's copy has every recipient's address and the IP address
   * and device each signer answered from; a recipient's copy has their own
   * address, other people's masked, and no IP address or device.
   *
   * Rejects with `failed_precondition` (`not_completed`) until the envelope is
   * completed, `permission_denied` for anyone else, and `unavailable`
   * (retryable) when the server could not seal it. Limited to 20 a minute.
   */
  async getCertificate(id: string, opts: DocSigningCallOptions = {}): Promise<CertificateDownload> {
    const path = `/envelopes/${encodeURIComponent(id)}/certificate`;
    const res = (await this.request('GET', path, { auth: true, binary: true, ...opts })) as {
      bytes: Uint8Array;
      contentType: string | null;
      disposition: string | null;
    };
    // A 2xx that is not a PDF (a proxy's page) is a failure, not a file to save.
    if (Buffer.from(res.bytes.subarray(0, 5)).toString('latin1') !== '%PDF-') {
      throw new DocSigningError('internal', `GET ${path} answered without a PDF`, {
        status: 200,
        reason: 'invalid_response',
      });
    }
    const named = /filename="([^"]+)"/.exec(res.disposition ?? '')?.[1];
    return {
      bytes: res.bytes,
      filename: named ?? `certificate-of-completion-${id}.pdf`,
      contentType: res.contentType?.split(';')[0]!.trim() || 'application/pdf',
    };
  }

  /**
   * Check a completed envelope's signatures. Public: sends no credentials, so
   * anyone holding the id can run it. Rejects with `not_found` while the
   * envelope is not completed. `GET /v1/doc-signing/verify/:id`
   */
  async verify(id: string, opts: DocSigningCallOptions = {}): Promise<VerificationResult> {
    return (await this.request('GET', `/verify/${encodeURIComponent(id)}`, {
      auth: false,
      ...opts,
    })) as VerificationResult;
  }

  // ── Templates ──────────────────────────────────────────────────────
  //
  // A template is a saved document with named roles and the fields each role
  // fills. `useTemplate` starts an envelope from one: the envelope is a copy,
  // and editing or deleting the template later changes nothing in it.
  //
  // Another account's template answers `not_found`, as a missing one does.

  /**
   * Save a template for an uploaded document. Every role and field is checked
   * as the envelope it would make. `POST /v1/doc-signing/templates`
   */
  async createTemplate(
    input: CreateTemplateInput,
    opts: DocSigningWriteOptions = {},
  ): Promise<Template> {
    return (await this.request('POST', '/templates', {
      body: input,
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    })) as Template;
  }

  /**
   * The caller's templates, newest first, without their roles and fields.
   * `GET /v1/doc-signing/templates`
   */
  async listTemplates(
    params: ListTemplatesParams = {},
    opts: DocSigningCallOptions = {},
  ): Promise<DocSigningPage<TemplateSummary>> {
    const query = new URLSearchParams();
    if (params.status) query.set('status', params.status);
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    const qs = query.toString();
    const res = await this.request('GET', `/templates${qs ? `?${qs}` : ''}`, {
      auth: true,
      ...opts,
    });
    // A bare array today; the object form is read too, as `list` does.
    if (Array.isArray(res)) return { items: res as TemplateSummary[], nextCursor: null };
    const page = (res ?? {}) as { items?: unknown; nextCursor?: unknown };
    return {
      items: Array.isArray(page.items) ? (page.items as TemplateSummary[]) : [],
      nextCursor: typeof page.nextCursor === 'string' ? page.nextCursor : null,
    };
  }

  /** Read a template with its roles and fields. `GET /v1/doc-signing/templates/:id` */
  async getTemplate(id: string, opts: DocSigningCallOptions = {}): Promise<Template> {
    return (await this.request('GET', `/templates/${encodeURIComponent(id)}`, {
      auth: true,
      ...opts,
    })) as Template;
  }

  /**
   * Change a template. A member left out is not changed; `roles` and `fields`
   * are replaced together or not at all. Envelopes already made from it are
   * not changed. `PUT /v1/doc-signing/templates/:id`
   */
  async updateTemplate(
    id: string,
    input: UpdateTemplateInput,
    opts: DocSigningCallOptions = {},
  ): Promise<Template> {
    return (await this.request('PUT', `/templates/${encodeURIComponent(id)}`, {
      body: input,
      auth: true,
      ...opts,
    })) as Template;
  }

  /**
   * Put a template away: it is kept and listed, and cannot be used until it
   * is unarchived (`template_archived`).
   * `POST /v1/doc-signing/templates/:id/archive`
   */
  async archiveTemplate(
    id: string,
    opts: DocSigningWriteOptions = {},
  ): Promise<TemplateArchiveResult> {
    return (await this.request('POST', `/templates/${encodeURIComponent(id)}/archive`, {
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    })) as TemplateArchiveResult;
  }

  /** Make an archived template usable again. `POST /v1/doc-signing/templates/:id/unarchive` */
  async unarchiveTemplate(
    id: string,
    opts: DocSigningWriteOptions = {},
  ): Promise<TemplateArchiveResult> {
    return (await this.request('POST', `/templates/${encodeURIComponent(id)}/unarchive`, {
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    })) as TemplateArchiveResult;
  }

  /**
   * Delete a template for good. Envelopes already made from it are not
   * changed. `DELETE /v1/doc-signing/templates/:id`
   */
  async deleteTemplate(
    id: string,
    opts: DocSigningCallOptions = {},
  ): Promise<TemplateDeleteResult> {
    return (await this.request('DELETE', `/templates/${encodeURIComponent(id)}`, {
      auth: true,
      ...opts,
    })) as TemplateDeleteResult;
  }

  /**
   * Start an envelope from a template: each recipient fills a role, and the
   * role's fields become that signer's placements.
   * `POST /v1/doc-signing/templates/:id/use`
   *
   * Without `activate` the result is a draft and nobody is asked; send it
   * with `send`. With `activate: true` the envelope is sent in the same call.
   * If sending is then refused, the call rejects and the draft stays in
   * `list`. Find it there and `send(id)` it: calling this again makes a
   * second draft, even with the same `idempotencyKey`, because the server
   * replays only a successful answer.
   */
  async useTemplate(
    id: string,
    input: UseTemplateInput,
    opts: DocSigningWriteOptions = {},
  ): Promise<Envelope> {
    return (await this.request('POST', `/templates/${encodeURIComponent(id)}/use`, {
      body: input,
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    })) as Envelope;
  }

  // ── Bulk send ──────────────────────────────────────────────────────

  /**
   * Send one template to a list of people: one envelope for each row, made
   * and sent by the server after this returns. Read the progress with
   * `getBulkSend`. Every row is checked first; with any problem and without
   * `skipInvalid` nothing is queued, and the error (`reason`
   * `bulk_send_rows_invalid`) lists the rows in `problems`.
   * `POST /v1/doc-signing/templates/:id/bulk-sends`
   */
  async bulkSend(
    templateId: string,
    input: BulkSendInput,
    opts: DocSigningWriteOptions = {},
  ): Promise<BulkSendCreated> {
    const { maxRows, maxBodyBytes } = BULK_SEND_LIMITS;
    const refuse = (message: string): never => {
      throw new DocSigningError('invalid_argument', message, { reason: 'bulk_send_rows_invalid' });
    };
    if (!Array.isArray(input.rows) || input.rows.length === 0) refuse('A bulk send needs at least one row');
    if (input.rows.length > maxRows) {
      refuse(`A bulk send takes at most ${maxRows} rows; got ${input.rows.length}`);
    }
    if (new TextEncoder().encode(JSON.stringify(input)).length > maxBodyBytes) {
      refuse(`A bulk send takes at most ${maxBodyBytes} bytes of JSON; send the list in parts`);
    }
    return (await this.request('POST', `/templates/${encodeURIComponent(templateId)}/bulk-sends`, {
      body: input,
      auth: true,
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    })) as BulkSendCreated;
  }

  /** A template's bulk sends, newest first, without their rows. `GET /v1/doc-signing/templates/:id/bulk-sends` */
  async listBulkSends(
    templateId: string,
    params: { limit?: number } = {},
    opts: DocSigningCallOptions = {},
  ): Promise<BulkSend[]> {
    const qs = params.limit !== undefined ? `?limit=${params.limit}` : '';
    const res = await this.request(
      'GET',
      `/templates/${encodeURIComponent(templateId)}/bulk-sends${qs}`,
      { auth: true, ...opts },
    );
    // A bare array today; the object form is read too, as `list` does.
    if (Array.isArray(res)) return res as BulkSend[];
    const items = (res as { items?: unknown } | null)?.items;
    if (Array.isArray(items)) return items as BulkSend[];
    // Never an empty list for an answer that could not be read.
    throw new DocSigningError('internal', 'The API answered a list of bulk sends in a form this SDK cannot read', {
      status: 200,
      reason: 'invalid_response',
    });
  }

  /**
   * A bulk send, its counts, and one page of its rows.
   * `GET /v1/doc-signing/templates/:id/bulk-sends/:batchId`
   */
  async getBulkSend(
    templateId: string,
    batchId: string,
    params: GetBulkSendParams = {},
    opts: DocSigningCallOptions = {},
  ): Promise<BulkSendDetail> {
    const query = new URLSearchParams();
    if (params.status) query.set('status', params.status);
    if (params.after !== undefined) query.set('after', String(params.after));
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    const qs = query.toString();
    return (await this.request(
      'GET',
      `/templates/${encodeURIComponent(templateId)}/bulk-sends/${encodeURIComponent(batchId)}${qs ? `?${qs}` : ''}`,
      { auth: true, ...opts },
    )) as BulkSendDetail;
  }

  /**
   * Stop the rows not yet sent. An envelope already made stays as it is: void
   * it with `void`. Asking again, or for a bulk send already done, changes
   * nothing. `POST /v1/doc-signing/templates/:id/bulk-sends/:batchId/cancel`
   */
  async cancelBulkSend(
    templateId: string,
    batchId: string,
    opts: DocSigningWriteOptions = {},
  ): Promise<BulkSend> {
    return (await this.request(
      'POST',
      `/templates/${encodeURIComponent(templateId)}/bulk-sends/${encodeURIComponent(batchId)}/cancel`,
      { auth: true, idempotencyKey: opts.idempotencyKey, signal: opts.signal, timeoutMs: opts.timeoutMs },
    )) as BulkSend;
  }

  // ── Embedded signing ───────────────────────────────────────────────

  /**
   * Make a short-lived signing link for one signer, to show the signing page
   * from your own product instead of BKey emailing them.
   * `POST /v1/doc-signing/envelopes/:id/signers/:signerId/embedded-link`
   *
   * Needs an OAuth client token holding `docsign:embed` (`DOCSIGN_EMBED_SCOPE`).
   * The envelope must be active and the signer asked, given by email, without
   * a BKey account, and not yet answered.
   *
   * **You vouch for who signs.** A signature made through this link is
   * recorded, in the proof and everywhere it is shown, as "Identified by
   * <you>, not by BKey": hand the link only to the person you have identified.
   *
   * Every call makes a new link and ends the signer's last one, so this takes
   * no `idempotencyKey` and no answer is ever replayed. The link is the
   * signer's whole credential: do not log or cache the result. Send the
   * signer's browser to `url` as a top-level navigation; the page cannot be
   * framed. The return URL proves nothing: use the `signer.signed` webhook,
   * or read the envelope, to learn what happened.
   */
  async createEmbeddedLink(
    envelopeId: string,
    signerId: string,
    input: CreateEmbeddedLinkInput = {},
    opts: DocSigningCallOptions = {},
  ): Promise<EmbeddedLink> {
    const body: CreateEmbeddedLinkInput = {};
    if (input.returnUrl !== undefined) body.returnUrl = input.returnUrl;
    if (input.expiresInSeconds !== undefined) body.expiresInSeconds = input.expiresInSeconds;
    return (await this.request(
      'POST',
      `/envelopes/${encodeURIComponent(envelopeId)}/signers/${encodeURIComponent(signerId)}/embedded-link`,
      { body, auth: true, signal: opts.signal, timeoutMs: opts.timeoutMs },
    )) as EmbeddedLink;
  }

  // ── Conveniences ───────────────────────────────────────────────────

  /**
   * Upload a PDF, create the envelope and send it, in one call.
   *
   * Pass `idempotencyKey` to make the whole call safe to repeat after a
   * failure: each of the three requests derives its own key from it.
   */
  async sendForSignature(
    input: SendForSignatureInput,
    opts: DocSigningWriteOptions = {},
  ): Promise<SendForSignatureResult> {
    if (input.signers.length === 0) {
      throw new DocSigningError('invalid_argument', 'At least one signer is required', {
        reason: 'no_signers',
      });
    }
    // Before the upload: a signer who cannot be placed must not cost a document.
    input.signers.forEach((signer, index) => {
      if (!hasPlacements(signer)) defaultPlacement(index, 1);
    });
    assertFillInFields(input.signers);
    const key = opts.idempotencyKey;
    assertCompositeIdempotencyKey(key, 'idempotencyKey for sendForSignature');
    const step = (name: string): DocSigningWriteOptions => ({
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
      idempotencyKey: key === undefined ? undefined : `${key}:${name}`,
    });

    const document = await this.uploadDocument(
      { file: input.file, filename: input.filename },
      { ...step('upload'), timeoutMs: opts.timeoutMs ?? UPLOAD_TIMEOUT_MS },
    );
    const created = await this.createEnvelope(
      {
        documentId: document.id,
        title: input.title ?? input.filename.replace(/\.pdf$/i, ''),
        description: input.description,
        signingOrder: input.signingOrder,
        signers: normalizeSigners(input.signers, document.pageCount, input.signingOrder),
        groups: input.groups,
        allowEmbeddedSigning: input.allowEmbeddedSigning,
        expiresInDays: input.expiresInDays,
      },
      step('create'),
    );
    const sent = await this.send(created.id, step('send'));
    return { document, envelope: { ...sent, signers: created.signers } };
  }

  /**
   * Poll an envelope until every signer has signed (with signer groups: every
   * group has reached its threshold) and the signed copy is sealed. Resolves
   * with the completed envelope. Rejects with `DocSigningIncompleteError` if
   * it is voided, expires or fails, or a signer group can no longer reach its
   * threshold, and with
   * `DocSigningTimeoutError` when `timeoutMs` passes first — signing waits on
   * people, so a timeout says nothing about the envelope; poll again later.
   */
  async waitForCompletion(id: string, opts: WaitForCompletionOptions = {}): Promise<Envelope> {
    for (const [name, value] of [
      ['pollIntervalMs', opts.pollIntervalMs],
      ['maxPollIntervalMs', opts.maxPollIntervalMs],
    ] as const) {
      if (value !== undefined && !(Number.isFinite(value) && value > 0)) {
        throw new DocSigningError('invalid_argument', `${name} must be a positive number`);
      }
    }
    const deadline = Date.now() + (opts.timeoutMs ?? 300_000);
    // Never faster than MIN_POLL_INTERVAL_MS, whatever is asked for.
    const maxInterval = Math.max(opts.maxPollIntervalMs ?? 15_000, MIN_POLL_INTERVAL_MS);
    let interval = Math.min(
      Math.max(opts.pollIntervalMs ?? 2000, MIN_POLL_INTERVAL_MS),
      maxInterval,
    );
    let last: Envelope | undefined;

    for (;;) {
      try {
        last = await this.get(id, { signal: opts.signal });
        opts.onPoll?.(last);
        if (last.status === 'completed') return last;
        if (last.status === 'voided' || last.status === 'expired' || last.status === 'failed') {
          throw new DocSigningIncompleteError(last);
        }
        // The server leaves such an envelope `active` and never finalizes
        // it: waiting on would only ever end in the timeout.
        if (last.status === 'active' && last.groups?.some((group) => group.status === 'failed')) {
          throw new DocSigningIncompleteError(last);
        }
      } catch (err) {
        // A dropped connection or a busy server is no reason to stop waiting.
        const transient =
          err instanceof DocSigningError &&
          !(err instanceof DocSigningIncompleteError) &&
          err.code !== 'aborted' &&
          err.retryable;
        if (!transient) throw err;
        if (err.retryAfterSeconds !== undefined) {
          interval = Math.max(interval, Math.min(err.retryAfterSeconds * 1000, maxInterval));
        }
      }

      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new DocSigningTimeoutError(
          `Envelope ${id} was not completed in time (last status: ${last?.status ?? 'unknown'})`,
          last,
        );
      }
      await sleep(Math.min(interval, remaining), opts.signal);
      interval = Math.min(Math.ceil(interval * 1.5), maxInterval);
    }
  }

  // ── HTTP ───────────────────────────────────────────────────────────

  private async request(
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    path: string,
    opts: {
      auth: boolean;
      body?: unknown;
      rawBody?: string;
      idempotencyKey?: string;
      signal?: AbortSignal;
      timeoutMs?: number;
      /** False for the one route that answers 2xx with no body. */
      expectBody?: boolean;
      /** The route answers 2xx with a file: resolve with its bytes and headers. Errors are still JSON. */
      binary?: boolean;
    },
  ): Promise<unknown> {
    const headers: Record<string, string> = {
      Accept: opts.binary ? 'application/pdf, application/json' : 'application/json',
    };
    if (method === 'POST') {
      const key = opts.idempotencyKey ?? randomUUID();
      if (!IDEMPOTENCY_KEY.test(key)) {
        throw new DocSigningError(
          'invalid_argument',
          'idempotencyKey must be 1-128 printable ASCII characters',
          { reason: 'invalid_idempotency_key' },
        );
      }
      headers['X-Idempotency-Key'] = key;
    }
    // Before the token: a public call must not trigger a credentials exchange.
    if (opts.auth) {
      let token: string;
      try {
        token = await abortable(this.transport.getToken(), opts.signal);
      } catch (cause) {
        if (cause instanceof DocSigningError) throw cause;
        // The caller's abort wins over whatever the token fetch then reports.
        if (opts.signal?.aborted) {
          throw new DocSigningError('aborted', 'The request was aborted', { cause });
        }
        throw tokenError(cause);
      }
      headers.Authorization = `Bearer ${token}`;
    }

    let body: string | undefined = opts.rawBody;
    if (body === undefined && opts.body !== undefined) body = JSON.stringify(opts.body);
    if (body !== undefined) headers['Content-Type'] = 'application/json';

    const timeout = AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    const signal = opts.signal ? AbortSignal.any([opts.signal, timeout]) : timeout;

    let res: Response;
    let text = '';
    let bytes: Uint8Array | undefined;
    try {
      res = await fetch(`${this.transport.baseUrl}/v1/doc-signing${path}`, {
        method,
        headers,
        body,
        signal,
      });
      if (opts.binary && res.ok) bytes = new Uint8Array(await res.arrayBuffer());
      else text = await res.text();
    } catch (cause) {
      if (opts.signal?.aborted) {
        throw new DocSigningError('aborted', 'The request was aborted', { cause });
      }
      if (timeout.aborted) {
        throw new DocSigningError('timeout', `No response from ${method} ${path} in time`, {
          cause,
        });
      }
      throw new DocSigningError(
        'network',
        `Could not reach the BKey API: ${cause instanceof Error ? cause.message : String(cause)}`,
        { cause },
      );
    }

    let json: unknown;
    let parsed = false;
    if (text.length > 0) {
      try {
        json = JSON.parse(text);
        parsed = true;
      } catch {
        json = undefined;
      }
    }
    if (!res.ok) {
      throw docSigningErrorFromResponse(res.status, json, res.headers.get('retry-after'));
    }
    if (bytes) {
      return {
        bytes,
        contentType: res.headers.get('content-type'),
        disposition: res.headers.get('content-disposition'),
      };
    }
    // A 2xx that is not the JSON this route returns (a proxy's page, an empty
    // body) is a failure, not an `undefined` result for the caller to trip on.
    if (opts.expectBody !== false && (!parsed || json === null || typeof json !== 'object')) {
      throw new DocSigningError(
        'internal',
        `${method} ${path} answered ${res.status} without the expected JSON body`,
        { status: res.status, reason: 'invalid_response' },
      );
    }
    return json;
  }
}
