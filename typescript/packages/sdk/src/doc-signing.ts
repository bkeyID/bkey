// copyright © 2025-2026 bkey inc. all rights reserved.

import { randomUUID } from 'node:crypto';
import type {
  AuditEvent,
  CreateEnvelopeInput,
  DocSigningCallOptions,
  DocSigningDocument,
  DocSigningPage,
  DocSigningWriteOptions,
  DocumentDownload,
  Envelope,
  ListEnvelopesParams,
  Placement,
  SendForSignatureInput,
  SendForSignatureResult,
  SignerInput,
  SignerShorthand,
  UploadDocumentInput,
  VerificationResult,
  WaitForCompletionOptions,
} from './doc-signing-types.js';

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
  | (string & {});

const REASON_BY_MESSAGE: readonly (readonly [string, DocSigningErrorReason])[] = [
  ['envelope not found', 'envelope_not_found'],
  // Before 'document not found': the public verify route's 404.
  ['completed document not found', 'not_completed'],
  ['document not found', 'document_not_found'],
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

  constructor(
    code: DocSigningErrorCode,
    message: string,
    opts: { status?: number; reason?: string; retryAfterSeconds?: number; cause?: unknown } = {},
  ) {
    super(message, opts.cause === undefined ? undefined : { cause: opts.cause });
    this.name = 'DocSigningError';
    this.code = code;
    this.status = opts.status ?? 0;
    this.reason = opts.reason;
    this.retryAfterSeconds = opts.retryAfterSeconds;
  }

  /** True when the same call may succeed if simply repeated later. */
  get retryable(): boolean {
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

/** The envelope ended without being completed: voided, expired or failed. */
export class DocSigningIncompleteError extends DocSigningError {
  readonly envelope: Envelope;

  constructor(envelope: Envelope) {
    super('failed_precondition', `Envelope ${envelope.id} ended as ${envelope.status}`, {
      reason: `envelope_${envelope.status}`,
    });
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
  });
}

// ─── Helpers ─────────────────────────────────────────────────────────

const DEFAULT_TIMEOUT_MS = 30_000;
const UPLOAD_TIMEOUT_MS = 120_000;
/** The upload route's request-body limit (JSON with the PDF as base64). */
const MAX_UPLOAD_BODY_BYTES = 20 * 1024 * 1024;
const IDEMPOTENCY_KEY = /^[\x20-\x7e]{1,128}$/;
/** Room left for the `:upload` / `:create` / `:send` suffixes of `sendForSignature`. */
const MAX_COMPOSITE_KEY_LENGTH = 120;

/**
 * The default box for the `index`-th signer: the last page, two columns,
 * stacked upwards from the bottom. Good enough to send a document without
 * laying it out; pass `placements` to put the marks where they belong.
 */
export function defaultPlacement(index: number, pageCount: number): Placement {
  const row = Math.floor(index / 2);
  return {
    pageNumber: Math.max(1, pageCount),
    x: index % 2 === 0 ? 0.08 : 0.56,
    y: Math.max(0.02, 0.84 - row * 0.09),
    width: 0.36,
    height: 0.07,
    type: 'signature',
  };
}

function normalizeSigners(signers: SignerShorthand[], pageCount: number): SignerInput[] {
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
    return { ...base, placements };
  });
}

function toBytes(file: Uint8Array | ArrayBuffer): Uint8Array {
  return file instanceof Uint8Array ? file : new Uint8Array(file);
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
      idempotencyKey: opts.idempotencyKey,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
    });
  }

  /** Every recorded event, newest first. `GET /v1/doc-signing/envelopes/:id/audit` */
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
    const key = opts.idempotencyKey;
    if (key !== undefined && key.length > MAX_COMPOSITE_KEY_LENGTH) {
      throw new DocSigningError(
        'invalid_argument',
        `idempotencyKey for sendForSignature is limited to ${MAX_COMPOSITE_KEY_LENGTH} characters`,
        { reason: 'invalid_idempotency_key' },
      );
    }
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
        signers: normalizeSigners(input.signers, document.pageCount),
        expiresInDays: input.expiresInDays,
      },
      step('create'),
    );
    const sent = await this.send(created.id, step('send'));
    return { document, envelope: { ...sent, signers: created.signers } };
  }

  /**
   * Poll an envelope until every signer has signed and the signed copy is
   * sealed. Resolves with the completed envelope. Rejects with
   * `DocSigningIncompleteError` if it is voided, expires or fails, and with
   * `DocSigningTimeoutError` when `timeoutMs` passes first — signing waits on
   * people, so a timeout says nothing about the envelope; poll again later.
   */
  async waitForCompletion(id: string, opts: WaitForCompletionOptions = {}): Promise<Envelope> {
    const deadline = Date.now() + (opts.timeoutMs ?? 300_000);
    const maxInterval = opts.maxPollIntervalMs ?? 15_000;
    let interval = Math.min(opts.pollIntervalMs ?? 2000, maxInterval);
    let last: Envelope | undefined;

    for (;;) {
      try {
        last = await this.get(id, { signal: opts.signal });
        opts.onPoll?.(last);
        if (last.status === 'completed') return last;
        if (last.status === 'voided' || last.status === 'expired' || last.status === 'failed') {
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
    method: 'GET' | 'POST',
    path: string,
    opts: {
      auth: boolean;
      body?: unknown;
      rawBody?: string;
      idempotencyKey?: string;
      signal?: AbortSignal;
      timeoutMs?: number;
    },
  ): Promise<unknown> {
    const headers: Record<string, string> = { Accept: 'application/json' };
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
        token = await this.transport.getToken();
      } catch (cause) {
        throw new DocSigningError(
          'unauthenticated',
          cause instanceof Error ? cause.message : 'Could not obtain an access token',
          { cause },
        );
      }
      headers.Authorization = `Bearer ${token}`;
    }

    let body: string | undefined = opts.rawBody;
    if (body === undefined && opts.body !== undefined) body = JSON.stringify(opts.body);
    if (body !== undefined) headers['Content-Type'] = 'application/json';

    const timeout = AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    const signal = opts.signal ? AbortSignal.any([opts.signal, timeout]) : timeout;

    let res: Response;
    let text: string;
    try {
      res = await fetch(`${this.transport.baseUrl}/v1/doc-signing${path}`, {
        method,
        headers,
        body,
        signal,
      });
      text = await res.text();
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
    if (text.length > 0) {
      try {
        json = JSON.parse(text);
      } catch {
        json = undefined;
      }
    }
    if (!res.ok) {
      throw docSigningErrorFromResponse(res.status, json, res.headers.get('retry-after'));
    }
    return json;
  }
}
