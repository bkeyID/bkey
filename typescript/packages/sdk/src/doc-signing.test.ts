// copyright © 2025-2026 bkey inc. all rights reserved.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { BKey, BKeyTokenError } from './client.js';
import {
  DocSigningError,
  DocSigningIncompleteError,
  DocSigningTimeoutError,
  MAX_DEFAULT_PLACEMENTS,
  assertCompositeIdempotencyKey,
  defaultPlacement,
  docSigningErrorFromResponse,
  tokenError,
} from './doc-signing.js';
import { BULK_SEND_LIMITS, DOCSIGN_EMBED_SCOPE, type Envelope, type SignerAssurance } from './doc-signing-types.js';

const API = 'https://api.bkey.id';
const ID = '3f0c8f5e-1d0a-4a52-9a53-0d6f7a1b2c3d';

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function apiError(status: number, code: string, message: string, reason?: string): Response {
  return json({ success: false, error: { code, message, ...(reason ? { reason } : {}) } }, status);
}

/** A client that already holds a token, so every fetch call is an API call. */
function client(): BKey {
  return new BKey({ apiUrl: `${API}/`, accessToken: 'tok' });
}

type Call = { url: string; method: string; headers: Record<string, string>; body: unknown };

function calls(mock: ReturnType<typeof vi.fn>): Call[] {
  return mock.mock.calls.map(([url, init]) => ({
    url: String(url),
    method: init.method,
    headers: init.headers,
    body: init.body === undefined ? undefined : JSON.parse(init.body),
  }));
}

function stubFetch(...responses: (Response | Error)[]): ReturnType<typeof vi.fn> {
  const mock = vi.fn();
  for (const r of responses) {
    if (r instanceof Error) mock.mockRejectedValueOnce(r);
    else mock.mockResolvedValueOnce(r);
  }
  vi.stubGlobal('fetch', mock);
  return mock;
}

const envelope = (status: string, extra: Record<string, unknown> = {}) => ({
  id: ID,
  title: 'NDA',
  status,
  ...extra,
});

beforeEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('docSigning routes', () => {
  it('uploadDocument posts the PDF as base64 with a generated idempotency key', async () => {
    const mock = stubFetch(json({ id: 'doc-1', pageCount: 2 }));
    const doc = await client().docSigning.uploadDocument({
      file: new TextEncoder().encode('%PDF-1.7'),
      filename: 'nda.pdf',
    });

    expect(doc.id).toBe('doc-1');
    const [call] = calls(mock);
    expect(call.url).toBe(`${API}/v1/doc-signing/documents`);
    expect(call.method).toBe('POST');
    expect(call.headers.Authorization).toBe('Bearer tok');
    expect(call.headers['X-Idempotency-Key']).toMatch(/^[0-9a-f-]{36}$/);
    expect(call.body).toEqual({
      file: Buffer.from('%PDF-1.7').toString('base64'),
      filename: 'nda.pdf',
      mimetype: 'application/pdf',
    });
  });

  it('uploadDocument accepts an ArrayBuffer', async () => {
    const mock = stubFetch(json({ id: 'doc-1' }));
    const bytes = new TextEncoder().encode('%PDF');
    await client().docSigning.uploadDocument({
      file: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
      filename: 'a.pdf',
    });
    expect((calls(mock)[0].body as { file: string }).file).toBe(
      Buffer.from('%PDF').toString('base64'),
    );
  });

  it('uploadDocument refuses a file over the request limit without calling the API', async () => {
    const mock = stubFetch();
    const err = await client()
      .docSigning.uploadDocument({ file: new Uint8Array(16 * 1024 * 1024), filename: 'big.pdf' })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DocSigningError);
    expect((err as DocSigningError).reason).toBe('file_too_large');
    expect(mock).not.toHaveBeenCalled();
  });

  it('createEnvelope sends the input unchanged', async () => {
    const mock = stubFetch(json(envelope('draft')));
    const input = {
      documentId: 'doc-1',
      title: 'NDA',
      signers: [
        {
          signerEmail: 'alex@example.com',
          placements: [{ pageNumber: 1, x: 0.1, y: 0.8, width: 0.3, height: 0.05 }],
        },
      ],
      expiresInDays: 7,
    };
    await client().docSigning.createEnvelope(input, { idempotencyKey: 'create-1' });

    const [call] = calls(mock);
    expect(call.url).toBe(`${API}/v1/doc-signing/envelopes`);
    expect(call.body).toEqual(input);
    expect(call.headers['X-Idempotency-Key']).toBe('create-1');
  });

  it('send activates the envelope', async () => {
    const mock = stubFetch(json(envelope('active')));
    const res = await client().docSigning.send(ID);
    expect(res.status).toBe('active');
    const [call] = calls(mock);
    expect(call.url).toBe(`${API}/v1/doc-signing/envelopes/${ID}/activate`);
    expect(call.method).toBe('POST');
    expect(call.body).toBeUndefined();
    expect(call.headers['X-Idempotency-Key']).toBeTruthy();
  });

  it('get, auditTrail and downloadUrl read with the bearer and no idempotency key', async () => {
    const mock = stubFetch(
      json(envelope('active')),
      json([{ id: 'a1', eventType: 'envelope.activated' }]),
      json({ url: 'https://files.example/x', filename: 'nda.pdf', pageCount: 2 }),
    );
    const api = client().docSigning;
    await api.get(ID);
    const audit = await api.auditTrail(ID);
    const download = await api.downloadUrl(ID);

    expect(audit[0].eventType).toBe('envelope.activated');
    expect(download.url).toBe('https://files.example/x');
    const made = calls(mock);
    expect(made.map((c) => c.url)).toEqual([
      `${API}/v1/doc-signing/envelopes/${ID}`,
      `${API}/v1/doc-signing/envelopes/${ID}/audit`,
      `${API}/v1/doc-signing/envelopes/${ID}/document-url`,
    ]);
    for (const c of made) {
      expect(c.method).toBe('GET');
      expect(c.headers.Authorization).toBe('Bearer tok');
      expect(c.headers['X-Idempotency-Key']).toBeUndefined();
    }
  });

  it('encodes ids into the path', async () => {
    const mock = stubFetch(json(envelope('active')));
    await client().docSigning.get('a/b?c');
    expect(calls(mock)[0].url).toBe(`${API}/v1/doc-signing/envelopes/a%2Fb%3Fc`);
  });

  it('void posts the reason and tolerates the empty response the API sends', async () => {
    const mock = stubFetch(new Response(null, { status: 200 }));
    await expect(
      client().docSigning.void(ID, { reason: 'wrong file' }),
    ).resolves.toBeUndefined();
    const [call] = calls(mock);
    expect(call.url).toBe(`${API}/v1/doc-signing/envelopes/${ID}/void`);
    expect(call.body).toEqual({ reason: 'wrong file' });
  });

  it('verify is public: no bearer, and no token exchange', async () => {
    const mock = stubFetch(json({ verified: true, signers: [] }));
    // No credentials at all: an authenticated call would throw before fetching.
    const res = await new BKey({ apiUrl: API }).docSigning.verify(ID);
    expect(res.verified).toBe(true);
    expect(mock).toHaveBeenCalledOnce();
    const [call] = calls(mock);
    expect(call.url).toBe(`${API}/v1/doc-signing/verify/${ID}`);
    expect(call.headers.Authorization).toBeUndefined();
  });

  it('an authenticated call without credentials is unauthenticated, and sends nothing', async () => {
    const mock = stubFetch();
    const err = await new BKey({ apiUrl: API }).docSigning.get(ID).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DocSigningError);
    expect((err as DocSigningError).code).toBe('unauthenticated');
    expect(mock).not.toHaveBeenCalled();
  });

  it('rejects a malformed idempotency key before calling the API', async () => {
    const mock = stubFetch();
    await expect(
      client().docSigning.send(ID, { idempotencyKey: 'bad\nkey' }),
    ).rejects.toMatchObject({ reason: 'invalid_idempotency_key' });
    expect(mock).not.toHaveBeenCalled();
  });
});

describe('docSigning.list', () => {
  it('passes status and limit and wraps the array the API returns today', async () => {
    const mock = stubFetch(json([envelope('active'), envelope('active', { id: 'e2' })]));
    const page = await client().docSigning.list({ status: 'active', limit: 2 });

    expect(calls(mock)[0].url).toBe(`${API}/v1/doc-signing/envelopes?status=active&limit=2`);
    expect(page.items.map((e) => e.id)).toEqual([ID, 'e2']);
    expect(page.nextCursor).toBeNull();
  });

  it('sends no query string when no filter is given', async () => {
    const mock = stubFetch(json([]));
    const page = await client().docSigning.list();
    expect(calls(mock)[0].url).toBe(`${API}/v1/doc-signing/envelopes`);
    expect(page).toEqual({ items: [], nextCursor: null });
  });

  it('reads a cursor when the API starts sending a page object', async () => {
    stubFetch(json({ items: [envelope('draft')], nextCursor: 'c2' }));
    const page = await client().docSigning.list({ limit: 1 });
    expect(page.items).toHaveLength(1);
    expect(page.nextCursor).toBe('c2');
  });
});

describe('docSigning error mapping', () => {
  const cases: [number, string, string, string | undefined][] = [
    [404, 'not_found', 'doc-signing: envelope not found', 'envelope_not_found'],
    [404, 'not_found', 'doc-signing: document not found', 'document_not_found'],
    [404, 'not_found', 'doc-signing: completed document not found', 'not_completed'],
    [403, 'permission_denied', 'doc-signing: not authorized for this envelope', 'not_authorized'],
    [400, 'invalid_argument', 'doc-signing: only PDF files are accepted', 'not_pdf'],
    [400, 'invalid_argument', 'doc-signing: file exceeds maximum size of 30MB', 'file_too_large'],
    [
      400,
      'invalid_argument',
      'doc-signing: document exceeds maximum of 500 pages',
      'too_many_pages',
    ],
    [400, 'invalid_argument', 'doc-signing: duplicate signer identifiers', 'duplicate_signers'],
    [400, 'failed_precondition', 'doc-signing: can only activate draft envelopes', 'not_draft'],
    [400, 'failed_precondition', 'doc-signing: envelope has no signers', 'no_signers'],
    [
      400,
      'failed_precondition',
      'doc-signing: cannot void a completed envelope',
      'already_completed',
    ],
    [400, 'failed_precondition', 'doc-signing: account is not active', 'account_inactive'],
    [
      400,
      'failed_precondition',
      'doc-signing: a required participant account (the owner or a registered signer) is not active',
      'participant_inactive',
    ],
    [409, 'already_exists', 'duplicate request in progress', 'idempotency_in_progress'],
    [401, 'unauthenticated', 'authentication required', undefined],
  ];

  it.each(cases)('%i %s "%s" → reason %s', async (status, code, message, reason) => {
    stubFetch(apiError(status, code, message));
    const err = (await client()
      .docSigning.get(ID)
      .catch((e: unknown) => e)) as DocSigningError;
    expect(err).toBeInstanceOf(DocSigningError);
    expect(err.code).toBe(code);
    expect(err.status).toBe(status);
    expect(err.message).toBe(message);
    expect(err.reason).toBe(reason);
  });

  it("prefers the API's own reason over one read from the message", () => {
    const err = docSigningErrorFromResponse(400, {
      success: false,
      error: {
        code: 'failed_precondition',
        message: 'doc-signing: envelope not found',
        reason: 'server_reason',
      },
    });
    expect(err.reason).toBe('server_reason');
  });

  it('falls back to the HTTP status when the body is not the API envelope', async () => {
    stubFetch(
      json({ statusCode: 429, error: 'Too Many Requests', message: 'Rate limit exceeded' }, 429, {
        'Retry-After': '12',
      }),
    );
    const err = (await client()
      .docSigning.verify(ID)
      .catch((e: unknown) => e)) as DocSigningError;
    expect(err.code).toBe('resource_exhausted');
    expect(err.message).toBe('Rate limit exceeded');
    expect(err.retryAfterSeconds).toBe(12);
    expect(err.retryable).toBe(true);
  });

  it('maps a non-JSON 5xx to internal', async () => {
    stubFetch(new Response('<html>bad gateway</html>', { status: 502 }));
    const err = (await client()
      .docSigning.get(ID)
      .catch((e: unknown) => e)) as DocSigningError;
    expect(err.code).toBe('internal');
    expect(err.status).toBe(502);
    expect(err.message).toBe('HTTP 502');
  });

  it('maps a failed connection to network, keeping the cause', async () => {
    const cause = new TypeError('fetch failed');
    stubFetch(cause);
    const err = (await client()
      .docSigning.get(ID)
      .catch((e: unknown) => e)) as DocSigningError;
    expect(err.code).toBe('network');
    expect(err.status).toBe(0);
    expect(err.cause).toBe(cause);
    expect(err.retryable).toBe(true);
  });

  it("maps the caller's abort to aborted", async () => {
    const controller = new AbortController();
    controller.abort();
    stubFetch(new DOMException('aborted', 'AbortError'));
    const err = (await client()
      .docSigning.get(ID, { signal: controller.signal })
      .catch((e: unknown) => e)) as DocSigningError;
    expect(err.code).toBe('aborted');
    expect(err.retryable).toBe(false);
  });

  it('a permission error is not retryable', () => {
    expect(docSigningErrorFromResponse(403, null).retryable).toBe(false);
  });
});

describe('docSigning.sendForSignature', () => {
  it('uploads, creates with default placements on the last page, then sends', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 3 }),
      json(envelope('draft', { signers: [{ id: 's1' }, { id: 's2' }] })),
      json(envelope('active')),
    );
    const res = await client().docSigning.sendForSignature({
      file: new TextEncoder().encode('%PDF'),
      filename: 'Mutual NDA.pdf',
      signers: ['alex@example.com', 'did:bkey:abc'],
      description: 'Please sign',
      expiresInDays: 14,
    });

    const made = calls(mock);
    expect(made.map((c) => c.url)).toEqual([
      `${API}/v1/doc-signing/documents`,
      `${API}/v1/doc-signing/envelopes`,
      `${API}/v1/doc-signing/envelopes/${ID}/activate`,
    ]);
    expect(made[1].body).toEqual({
      documentId: 'doc-1',
      title: 'Mutual NDA',
      description: 'Please sign',
      signers: [
        { signerEmail: 'alex@example.com', placements: [defaultPlacement(0, 3)] },
        { signerDid: 'did:bkey:abc', placements: [defaultPlacement(1, 3)] },
      ],
      expiresInDays: 14,
    });
    expect(defaultPlacement(0, 3).pageNumber).toBe(3);
    // Each request has its own generated key.
    const keys = made.map((c) => c.headers['X-Idempotency-Key']);
    expect(new Set(keys).size).toBe(3);
    // The activated envelope, with the signers the create call returned.
    expect(res.envelope.status).toBe('active');
    expect(res.envelope.signers).toHaveLength(2);
    expect(res.document.id).toBe('doc-1');
  });

  it("keeps a signer's own placements and fields", async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      json(envelope('draft')),
      json(envelope('active')),
    );
    const placements = [{ pageNumber: 1, x: 0.5, y: 0.5, width: 0.2, height: 0.05 }];
    await client().docSigning.sendForSignature({
      file: new Uint8Array([1]),
      filename: 'a.pdf',
      title: 'Custom',
      signers: [{ signerEmail: 'a@example.com', signerName: 'A', stepOrder: 2, placements }],
    });
    expect(calls(mock)[1].body).toMatchObject({
      title: 'Custom',
      signers: [{ signerEmail: 'a@example.com', signerName: 'A', stepOrder: 2, placements }],
    });
  });

  it('numbers the steps of a sequential envelope in list order', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      json(envelope('draft')),
      json(envelope('active')),
    );
    await client().docSigning.sendForSignature({
      file: new Uint8Array([1]),
      filename: 'a.pdf',
      signingOrder: 'sequential',
      signers: ['a@x.com', 'b@y.com', { signerEmail: 'c@z.com', stepOrder: 7 }],
    });
    const body = calls(mock)[1].body as { signingOrder: string; signers: { stepOrder?: number }[] };
    expect(body.signingOrder).toBe('sequential');
    expect(body.signers.map((x) => x.stepOrder)).toEqual([1, 2, 7]);
  });

  it('leaves the steps of a parallel envelope to the server', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      json(envelope('draft')),
      json(envelope('active')),
    );
    await client().docSigning.sendForSignature({
      file: new Uint8Array([1]),
      filename: 'a.pdf',
      signers: ['a@x.com', 'b@y.com'],
    });
    const body = calls(mock)[1].body as { signers: { stepOrder?: number }[] };
    expect(body.signers.map((x) => x.stepOrder)).toEqual([undefined, undefined]);
  });

  it('derives one idempotency key per step from the one supplied', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      json(envelope('draft')),
      json(envelope('active')),
    );
    await client().docSigning.sendForSignature(
      { file: new Uint8Array([1]), filename: 'a.pdf', signers: ['a@example.com'] },
      { idempotencyKey: 'order-42' },
    );
    expect(calls(mock).map((c) => c.headers['X-Idempotency-Key'])).toEqual([
      'order-42:upload',
      'order-42:create',
      'order-42:send',
    ]);
  });

  it('stops at the first failing step', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      apiError(400, 'invalid_argument', 'doc-signing: duplicate signer identifiers'),
    );
    await expect(
      client().docSigning.sendForSignature({
        file: new Uint8Array([1]),
        filename: 'a.pdf',
        signers: ['a@example.com', 'a@example.com'],
      }),
    ).rejects.toMatchObject({ reason: 'duplicate_signers' });
    expect(mock).toHaveBeenCalledTimes(2);
  });

  it('requires a signer, and a composite key that leaves room for its suffix', async () => {
    const mock = stubFetch();
    const api = client().docSigning;
    await expect(
      api.sendForSignature({ file: new Uint8Array([1]), filename: 'a.pdf', signers: [] }),
    ).rejects.toMatchObject({ reason: 'no_signers' });
    await expect(
      api.sendForSignature(
        { file: new Uint8Array([1]), filename: 'a.pdf', signers: ['a@example.com'] },
        { idempotencyKey: 'k'.repeat(121) },
      ),
    ).rejects.toMatchObject({ reason: 'invalid_idempotency_key' });
    expect(mock).not.toHaveBeenCalled();
  });
});

describe('docSigning hardening', () => {
  it('sendForSignature refuses a 21st signer without placements before uploading', async () => {
    const mock = stubFetch();
    const signers = Array.from({ length: 21 }, (_, i) => `s${i}@example.com`);
    await expect(
      client().docSigning.sendForSignature({ file: new Uint8Array([1]), filename: 'a.pdf', signers }),
    ).rejects.toMatchObject({ reason: 'placements_required' });
    expect(mock).not.toHaveBeenCalled();
  });

  it('sendForSignature accepts a 21st signer who brings placements', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      json(envelope('draft')),
      json(envelope('active')),
    );
    const placements = [{ pageNumber: 1, x: 0.1, y: 0.1, width: 0.2, height: 0.05 }];
    const signers = [
      ...Array.from({ length: 20 }, (_, i) => `s${i}@example.com`),
      { signerEmail: 'last@example.com', placements },
    ];
    await client().docSigning.sendForSignature({ file: new Uint8Array([1]), filename: 'a.pdf', signers });
    expect((calls(mock)[1].body as { signers: unknown[] }).signers).toHaveLength(21);
  });

  it('sendForSignature refuses an empty idempotency key', async () => {
    const mock = stubFetch();
    await expect(
      client().docSigning.sendForSignature(
        { file: new Uint8Array([1]), filename: 'a.pdf', signers: ['a@example.com'] },
        { idempotencyKey: '' },
      ),
    ).rejects.toMatchObject({ reason: 'invalid_idempotency_key' });
    await expect(client().docSigning.send(ID, { idempotencyKey: '' })).rejects.toMatchObject({
      reason: 'invalid_idempotency_key',
    });
    expect(mock).not.toHaveBeenCalled();
  });

  it.each([
    ['an HTML page', new Response('<html>portal</html>', { status: 200 })],
    ['an empty body', new Response(null, { status: 200 })],
    ['a JSON scalar', new Response('"ok"', { status: 200 })],
  ])('a 2xx with %s is a DocSigningError, not undefined', async (_name, response) => {
    stubFetch(response);
    const err = (await client()
      .docSigning.get(ID)
      .catch((e: unknown) => e)) as DocSigningError;
    expect(err).toBeInstanceOf(DocSigningError);
    expect(err.code).toBe('internal');
    expect(err.reason).toBe('invalid_response');
    expect(err.status).toBe(200);
  });

  it('list does not report an unreadable 2xx as an empty page', async () => {
    stubFetch(new Response('<html></html>', { status: 200 }));
    await expect(client().docSigning.list()).rejects.toMatchObject({ reason: 'invalid_response' });
  });

  it.each([0, -1, Number.NaN])('waitForCompletion rejects pollIntervalMs %s', async (value) => {
    const mock = stubFetch();
    await expect(
      client().docSigning.waitForCompletion(ID, { pollIntervalMs: value }),
    ).rejects.toMatchObject({ code: 'invalid_argument' });
    await expect(
      client().docSigning.waitForCompletion(ID, { maxPollIntervalMs: value }),
    ).rejects.toMatchObject({ code: 'invalid_argument' });
    expect(mock).not.toHaveBeenCalled();
  });

  it('waitForCompletion never polls faster than the floor', async () => {
    vi.useFakeTimers();
    const mock = vi.fn().mockImplementation(async () => json(envelope('active')));
    vi.stubGlobal('fetch', mock);
    const done = client()
      .docSigning.waitForCompletion(ID, { pollIntervalMs: 1, maxPollIntervalMs: 1, timeoutMs: 2000 })
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(2500);
    expect(await done).toBeInstanceOf(DocSigningTimeoutError);
    // 2 s at one poll per 500 ms: 5 reads, not thousands.
    expect(mock.mock.calls.length).toBeLessThanOrEqual(5);
  });
});

describe('docSigning token failures', () => {
  it('classifies only a refusal as unauthenticated', () => {
    expect(tokenError(new BKeyTokenError('bad secret', 401))).toMatchObject({
      code: 'unauthenticated',
      retryable: false,
    });
    expect(tokenError(new Error('No access token. Authenticate first.'))).toMatchObject({
      code: 'unauthenticated',
      retryable: false,
    });
    expect(tokenError(new BKeyTokenError('down', 503))).toMatchObject({
      code: 'unavailable',
      retryable: true,
    });
    expect(tokenError(new BKeyTokenError('slow down', 429)).code).toBe('resource_exhausted');
    expect(tokenError(new TypeError('fetch failed'))).toMatchObject({
      code: 'network',
      retryable: true,
    });
    expect(tokenError(new DOMException('timed out', 'TimeoutError'))).toMatchObject({
      code: 'timeout',
      retryable: true,
    });
    expect(tokenError(new SyntaxError('Unexpected token <')).code).toBe('network');
  });

  it('a rejected client secret is unauthenticated', async () => {
    stubFetch(json({ error: 'invalid_client', error_description: 'Bad credentials' }, 401));
    const bkey = new BKey({ apiUrl: API, clientId: 'c', clientSecret: 's' });
    await expect(bkey.docSigning.get(ID)).rejects.toMatchObject({
      code: 'unauthenticated',
      status: 401,
      message: 'Client credentials exchange failed: Bad credentials',
    });
  });

  it('waitForCompletion keeps waiting when the token renewal drops', async () => {
    vi.useFakeTimers();
    const token = () => json({ access_token: 'tok', expires_in: 3600 });
    const mock = stubFetch(
      new TypeError('fetch failed'), // token exchange: connection dropped
      json({ error: 'server_error' }, 503), // token exchange: endpoint down
      token(),
      json(envelope('completed')),
    );
    const bkey = new BKey({ apiUrl: API, clientId: 'c', clientSecret: 's' });
    const done = bkey.docSigning.waitForCompletion(ID, { pollIntervalMs: 500 });
    await vi.advanceTimersByTimeAsync(5000);
    await expect(done).resolves.toMatchObject({ status: 'completed' });
    expect(mock).toHaveBeenCalledTimes(4);
  });

  it.each([503, 429])('waitForCompletion keeps waiting when a token refresh gets a %s', async (status) => {
    vi.useFakeTimers();
    const mock = stubFetch(
      json({ error: 'server_error' }, status), // refresh: endpoint down or busy
      json({ access_token: 'tok2', expires_in: 3600 }), // refresh again: fine
      json(envelope('completed')),
    );
    const bkey = new BKey({
      apiUrl: API,
      clientId: 'c',
      accessToken: 'expired',
      refreshToken: 'r',
      tokenExpiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    const done = bkey.docSigning.waitForCompletion(ID, { pollIntervalMs: 500 });
    await vi.advanceTimersByTimeAsync(5000);
    await expect(done).resolves.toMatchObject({ status: 'completed' });
    // Token requests carry a form body, so read the raw calls.
    const made = mock.mock.calls as [string, { headers: Record<string, string> }][];
    expect(made.map(([url]) => String(url))).toEqual([
      `${API}/oauth/token`,
      `${API}/oauth/token`,
      `${API}/v1/doc-signing/envelopes/${ID}`,
    ]);
    expect(made[2][1].headers.Authorization).toBe('Bearer tok2');
  });

  it('a refused token refresh (4xx) ends the wait as unauthenticated', async () => {
    vi.useFakeTimers();
    const mock = stubFetch(json({ error: 'invalid_grant' }, 400));
    const bkey = new BKey({
      apiUrl: API,
      clientId: 'c',
      accessToken: 'expired',
      refreshToken: 'r',
      tokenExpiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    const done = bkey.docSigning
      .waitForCompletion(ID, { pollIntervalMs: 500 })
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(5000);
    expect(await done).toMatchObject({ code: 'unauthenticated', retryable: false });
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it('an abort during token renewal ends the wait at once, as an abort', async () => {
    // The token endpoint never answers.
    const mock = vi.fn().mockImplementation(() => new Promise(() => undefined));
    vi.stubGlobal('fetch', mock);
    const controller = new AbortController();
    const bkey = new BKey({ apiUrl: API, clientId: 'c', clientSecret: 's' });
    const started = Date.now();
    const done = bkey.docSigning
      .waitForCompletion(ID, { signal: controller.signal })
      .catch((e: unknown) => e);
    await new Promise((r) => setTimeout(r, 20));
    controller.abort();
    const err = (await done) as DocSigningError;
    expect(err).toBeInstanceOf(DocSigningError);
    expect(err.code).toBe('aborted');
    expect(err.retryable).toBe(false);
    expect(Date.now() - started).toBeLessThan(2000);
    expect(mock).toHaveBeenCalledOnce();
  });

  it('a token failure after the caller aborted is an abort, not a timeout', async () => {
    const controller = new AbortController();
    controller.abort();
    stubFetch(new DOMException('timed out', 'TimeoutError'));
    const bkey = new BKey({ apiUrl: API, clientId: 'c', clientSecret: 's' });
    await expect(bkey.docSigning.get(ID, { signal: controller.signal })).rejects.toMatchObject({
      code: 'aborted',
    });
  });

  it('waitForCompletion stops at once when the credentials are refused', async () => {
    const mock = stubFetch(json({ error: 'invalid_client' }, 401));
    const bkey = new BKey({ apiUrl: API, clientId: 'c', clientSecret: 's' });
    await expect(bkey.docSigning.waitForCompletion(ID)).rejects.toMatchObject({
      code: 'unauthenticated',
    });
    expect(mock).toHaveBeenCalledOnce();
  });
});

describe('defaultPlacement', () => {
  it('keeps every box inside the page, and no two boxes overlap', () => {
    const boxes = Array.from({ length: MAX_DEFAULT_PLACEMENTS }, (_, i) => defaultPlacement(i, 2));
    for (const p of boxes) {
      expect(p.x).toBeGreaterThanOrEqual(0);
      expect(p.x + p.width).toBeLessThanOrEqual(1);
      expect(p.y).toBeGreaterThanOrEqual(0);
      expect(p.y + p.height).toBeLessThanOrEqual(1);
    }
    for (let a = 0; a < boxes.length; a++) {
      for (let b = a + 1; b < boxes.length; b++) {
        const [p, q] = [boxes[a], boxes[b]];
        const apart =
          p.x + p.width <= q.x || q.x + q.width <= p.x ||
          p.y + p.height <= q.y || q.y + q.height <= p.y;
        expect(apart, `boxes ${a} and ${b}`).toBe(true);
      }
    }
    expect(defaultPlacement(0, 0).pageNumber).toBe(1);
  });

  it('refuses a signer beyond what fits instead of stacking boxes', () => {
    expect(() => defaultPlacement(MAX_DEFAULT_PLACEMENTS, 2)).toThrow(DocSigningError);
    expect(() => defaultPlacement(-1, 2)).toThrow(DocSigningError);
  });
});

describe('docSigning.waitForCompletion', () => {
  it('polls with a growing delay until the envelope completes', async () => {
    vi.useFakeTimers();
    const mock = stubFetch(
      json(envelope('active')),
      json(envelope('active')),
      json(envelope('finalizing')),
      json(envelope('completed')),
    );
    const seen: string[] = [];
    const sleeps: number[] = [];
    const realSetTimeout = globalThis.setTimeout;
    vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number) => {
      sleeps.push(ms ?? 0);
      return realSetTimeout(fn, ms);
    }) as typeof setTimeout);

    const done = client().docSigning.waitForCompletion(ID, {
      pollIntervalMs: 1000,
      maxPollIntervalMs: 2000,
      onPoll: (e) => seen.push(e.status),
    });
    await vi.advanceTimersByTimeAsync(10_000);

    await expect(done).resolves.toMatchObject({ status: 'completed' });
    expect(seen).toEqual(['active', 'active', 'finalizing', 'completed']);
    expect(mock).toHaveBeenCalledTimes(4);
    expect(sleeps.filter((ms) => ms === 1000 || ms === 1500 || ms === 2000)).toEqual([
      1000, 1500, 2000,
    ]);
  });

  it.each(['voided', 'expired', 'failed'])('rejects when the envelope ends as %s', async (s) => {
    stubFetch(json(envelope(s)));
    const err = await client()
      .docSigning.waitForCompletion(ID)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DocSigningIncompleteError);
    expect((err as DocSigningIncompleteError).envelope.status).toBe(s);
    expect((err as DocSigningIncompleteError).reason).toBe(`envelope_${s}`);
  });

  it('times out with the last envelope it read', async () => {
    vi.useFakeTimers();
    const mock = vi.fn().mockImplementation(async () => json(envelope('active')));
    vi.stubGlobal('fetch', mock);

    const done = client()
      .docSigning.waitForCompletion(ID, { timeoutMs: 5000, pollIntervalMs: 1000 })
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(6000);

    const err = await done;
    expect(err).toBeInstanceOf(DocSigningTimeoutError);
    expect((err as DocSigningTimeoutError).code).toBe('timeout');
    expect((err as DocSigningTimeoutError).envelope?.status).toBe('active');
    expect(mock.mock.calls.length).toBeGreaterThan(1);
  });

  it('keeps waiting through a dropped connection and a 503', async () => {
    vi.useFakeTimers();
    const mock = stubFetch(
      new TypeError('fetch failed'),
      apiError(503, 'unavailable', 'try later'),
      json(envelope('completed')),
    );
    const done = client().docSigning.waitForCompletion(ID, { pollIntervalMs: 500 });
    await vi.advanceTimersByTimeAsync(3000);
    await expect(done).resolves.toMatchObject({ status: 'completed' });
    expect(mock).toHaveBeenCalledTimes(3);
  });

  it('does not retry an error that will not go away', async () => {
    const mock = stubFetch(apiError(404, 'not_found', 'doc-signing: envelope not found'));
    await expect(client().docSigning.waitForCompletion(ID)).rejects.toMatchObject({
      reason: 'envelope_not_found',
    });
    expect(mock).toHaveBeenCalledOnce();
  });

  it('stops when the caller aborts', async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async () => json(envelope('active'))),
    );
    const controller = new AbortController();
    const done = client()
      .docSigning.waitForCompletion(ID, { signal: controller.signal, pollIntervalMs: 1000 })
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(500);
    controller.abort();
    const err = await done;
    expect(err).toBeInstanceOf(DocSigningError);
    expect((err as DocSigningError).code).toBe('aborted');
  });
});

describe('docSigning signer groups', () => {
  const placements = [{ pageNumber: 1, x: 0.1, y: 0.8, width: 0.3, height: 0.05 }];

  it('createEnvelope sends groups and each member\'s group unchanged, and reads them back', async () => {
    const groups = [{ id: 'g1', name: 'Board', threshold: 2, size: 3, signed: 0, stepOrder: 1, status: 'open' }];
    const mock = stubFetch(json(envelope('draft', { groups, signers: [{ id: 's1', groupId: 'g1' }] })));
    const input = {
      documentId: 'doc-1',
      title: 'Resolution',
      groups: [{ key: 'board', name: 'Board', threshold: 2 }],
      signers: ['ada', 'ben', 'cy'].map((name) => ({
        signerEmail: `${name}@example.com`,
        group: 'board',
        placements,
      })),
    };
    const created = await client().docSigning.createEnvelope(input);
    expect(calls(mock)[0].body).toEqual(input);
    expect(created.groups).toEqual(groups);
    expect(created.signers?.[0]?.groupId).toBe('g1');
  });

  it('surfaces the API\'s refusal reason for a bad group', async () => {
    stubFetch(apiError(400, 'invalid_argument', 'doc-signing: threshold', 'quorum_threshold'));
    await expect(
      client().docSigning.createEnvelope({ documentId: 'd', title: 't', signers: [] }),
    ).rejects.toMatchObject({ code: 'invalid_argument', status: 400, reason: 'quorum_threshold' });
  });

  it('sendForSignature passes groups on, and gives the members of a group one step in a sequential envelope', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      json(envelope('draft')),
      json(envelope('active')),
    );
    const groups = [{ key: 'board', name: 'Board', threshold: 2 }];
    await client().docSigning.sendForSignature({
      file: new Uint8Array([1]),
      filename: 'a.pdf',
      signingOrder: 'sequential',
      groups,
      signers: [
        'first@x.com',
        { signerEmail: 'ada@x.com', group: 'board' },
        { signerEmail: 'ben@x.com', group: 'board' },
        'between@x.com',
        { signerEmail: 'cy@x.com', group: 'board' },
        { signerEmail: 'own@x.com', group: 'other', stepOrder: 9 },
        { signerEmail: 'follows@x.com', group: 'other' },
      ],
    });
    const body = calls(mock)[1].body as {
      groups: unknown;
      signers: { group?: string; stepOrder?: number }[];
    };
    expect(body.groups).toEqual(groups);
    // The group is one turn, where its first member stands: "between" is the third, not the fourth.
    expect(body.signers.map((s) => s.stepOrder)).toEqual([1, 2, 2, 3, 2, 9, 9]);
    expect(body.signers.map((s) => s.group)).toEqual([
      undefined,
      'board',
      'board',
      undefined,
      'board',
      'other',
      'other',
    ]);
  });

  it('numbers the steps of a sequential envelope 1..n with none left empty, wherever its groups stand', async () => {
    const m = (email: string, group?: string) => (group ? { signerEmail: email, group } : email);
    const lists: Record<string, { signers: (string | { signerEmail: string; group: string })[]; steps: number[] }> = {
      // The server moves from step 1 to step 2: a list sent as 1, 1, 3 would ask nobody there.
      'a group first': { signers: [m('a@x.com', 'g'), m('b@x.com', 'g'), 'c@x.com'], steps: [1, 1, 2] },
      'a group last': { signers: ['a@x.com', m('b@x.com', 'g'), m('c@x.com', 'g')], steps: [1, 2, 2] },
      'two groups': {
        signers: [m('a@x.com', 'g'), m('b@x.com', 'g'), m('c@x.com', 'h'), m('d@x.com', 'h'), 'e@x.com'],
        steps: [1, 1, 2, 2, 3],
      },
      'members apart': {
        signers: [m('a@x.com', 'g'), 'b@x.com', m('c@x.com', 'h'), m('d@x.com', 'g'), 'e@x.com', m('f@x.com', 'h')],
        steps: [1, 2, 3, 1, 4, 3],
      },
      'no group': { signers: ['a@x.com', 'b@x.com', 'c@x.com'], steps: [1, 2, 3] },
    };
    for (const [what, { signers, steps }] of Object.entries(lists)) {
      const mock = stubFetch(json({ id: 'doc-1', pageCount: 1 }), json(envelope('draft')), json(envelope('active')));
      await client().docSigning.sendForSignature({
        file: new Uint8Array([1]),
        filename: 'a.pdf',
        signingOrder: 'sequential',
        groups: [
          { key: 'g', name: 'G', threshold: 1 },
          { key: 'h', name: 'H', threshold: 1 },
        ],
        signers,
      });
      const sent = (calls(mock)[1].body as { signers: { stepOrder: number }[] }).signers.map((s) => s.stepOrder);
      expect([what, sent]).toEqual([what, steps]);
      // Every step from 1 to the last is held by somebody.
      const held = [...new Set(sent)].sort((a, b) => a - b);
      expect([what, held]).toEqual([what, Array.from({ length: held.length }, (_, i) => i + 1)]);
    }
  });

  it('sendForSignature sends no groups member for an envelope without one', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      json(envelope('draft')),
      json(envelope('active')),
    );
    await client().docSigning.sendForSignature({
      file: new Uint8Array([1]),
      filename: 'a.pdf',
      signers: ['a@x.com'],
    });
    const body = calls(mock)[1].body as Record<string, unknown>;
    expect('groups' in body).toBe(false);
    expect('allowEmbeddedSigning' in body).toBe(false);
  });

  it('waitForCompletion stops when a group can no longer reach its threshold, instead of timing out', async () => {
    const failed = envelope('active', {
      groups: [{ id: 'g1', name: 'Board', threshold: 2, size: 3, signed: 0, stepOrder: 1, status: 'failed' }],
    });
    const mock = stubFetch(json(failed));
    const err = await client()
      .docSigning.waitForCompletion(ID)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DocSigningIncompleteError);
    expect(err).toMatchObject({ reason: 'group_threshold_unreachable', retryable: false });
    expect((err as DocSigningIncompleteError).message).toContain('"Board" can no longer reach its threshold');
    expect((err as DocSigningIncompleteError).envelope).toEqual(failed);
    expect(mock).toHaveBeenCalledOnce();
  });

  it('waitForCompletion keeps waiting while a group is open, and completes with a group that is met', async () => {
    vi.useFakeTimers();
    const group = { id: 'g1', name: 'Board', threshold: 2, size: 3, signed: 1, stepOrder: 1 };
    const mock = stubFetch(
      json(envelope('active', { groups: [{ ...group, status: 'open' }] })),
      json(envelope('completed', { groups: [{ ...group, signed: 2, status: 'met' }] })),
    );
    const done = client().docSigning.waitForCompletion(ID, { pollIntervalMs: 500 });
    await vi.advanceTimersByTimeAsync(600);
    expect((await done).groups?.[0]?.status).toBe('met');
    expect(mock).toHaveBeenCalledTimes(2);
  });

  it('a voided envelope with a failed group still ends as voided', () => {
    const err = new DocSigningIncompleteError({
      ...(envelope('voided') as unknown as Envelope),
      groups: [{ id: 'g1', name: 'Board', threshold: 2, size: 3, signed: 0, stepOrder: 1, status: 'failed' }],
    });
    expect(err.reason).toBe('envelope_voided');
  });
});

describe('docSigning.remind', () => {
  const SIGNER = '9b2d6c1e-5f4a-4c3b-8a7d-6e5f4a3b2c1d';
  const answer = {
    envelopeId: ID,
    reminded: 1,
    signers: [
      { signerId: SIGNER, result: 'reminded' },
      { signerId: 's2', result: 'not_waiting' },
      { signerId: 's3', result: 'too_soon' },
    ],
  };

  it('posts to the remind route with the bearer and no body, and returns each signer\'s result', async () => {
    const mock = stubFetch(json(answer));
    const result = await client().docSigning.remind(ID);
    expect(result).toEqual(answer);
    const [call] = calls(mock);
    expect(call.method).toBe('POST');
    expect(call.url).toBe(`${API}/v1/doc-signing/envelopes/${ID}/remind`);
    expect(call.headers.Authorization).toBe('Bearer tok');
    expect(call.headers['X-Idempotency-Key']).toMatch(/^[0-9a-f-]{36}$/);
    // No body and no content type: the route reads that as "everyone waiting".
    expect(call.body).toBeUndefined();
    expect(call.headers['Content-Type']).toBeUndefined();
  });

  it('sends only signerId to remind one signer, passes the caller\'s key, and encodes the id', async () => {
    const mock = stubFetch(json({ envelopeId: ID, reminded: 0, signers: [{ signerId: SIGNER, result: 'signer_limit' }] }));
    const result = await client().docSigning.remind('a/b', { signerId: SIGNER, idempotencyKey: 'k1' });
    expect(result.reminded).toBe(0);
    expect(result.signers).toEqual([{ signerId: SIGNER, result: 'signer_limit' }]);
    const [call] = calls(mock);
    expect(call.url).toBe(`${API}/v1/doc-signing/envelopes/a%2Fb/remind`);
    expect(call.body).toEqual({ signerId: SIGNER });
    expect(call.headers['X-Idempotency-Key']).toBe('k1');
  });

  it('surfaces each refusal as the API sent it', async () => {
    const refusals: [number, string, string | undefined, boolean][] = [
      [404, 'not_found', undefined, false],
      [404, 'not_found', 'signer_not_found', false],
      [403, 'permission_denied', undefined, false],
      [412, 'failed_precondition', 'envelope_not_active', false],
      [429, 'resource_exhausted', undefined, true],
    ];
    for (const [status, code, reason, retryable] of refusals) {
      stubFetch(apiError(status, code, 'doc-signing: refused', reason));
      await expect(client().docSigning.remind(ID)).rejects.toMatchObject({ status, code, reason, retryable });
    }
  });
});

describe('docSigning embedded signing', () => {
  const SIGNER = '9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d';
  const link = {
    envelopeId: ID,
    signerId: SIGNER,
    url: 'https://bkey.id/sign/doc/tok',
    expiresAt: '2026-12-24T18:05:00.000Z',
    returnUrl: 'https://app.client.example/done?order=7',
  };

  it('names the scope the route needs', () => {
    expect(DOCSIGN_EMBED_SCOPE).toBe('docsign:embed');
  });

  it('createEmbeddedLink posts to the signer\'s route with the bearer and returns the link', async () => {
    const mock = stubFetch(json(link));
    const made = await client().docSigning.createEmbeddedLink(ID, SIGNER, {
      returnUrl: 'https://app.client.example/done?order=7',
      expiresInSeconds: 120,
    });
    expect(made).toEqual(link);
    const [call] = calls(mock);
    expect(call.method).toBe('POST');
    expect(call.url).toBe(`${API}/v1/doc-signing/envelopes/${ID}/signers/${SIGNER}/embedded-link`);
    expect(call.headers.Authorization).toBe('Bearer tok');
    expect(call.body).toEqual({
      returnUrl: 'https://app.client.example/done?order=7',
      expiresInSeconds: 120,
    });
  });

  it('sends an empty body when nothing is asked for, and only the members the route knows', async () => {
    const mock = stubFetch(json(link), json(link));
    await client().docSigning.createEmbeddedLink(ID, SIGNER);
    // The route's body is strict: a stray member would be refused.
    await client().docSigning.createEmbeddedLink(ID, SIGNER, {
      expiresInSeconds: 60,
      idempotencyKey: 'x',
    } as never);
    expect(calls(mock).map((c) => c.body)).toEqual([{}, { expiresInSeconds: 60 }]);
  });

  it('never repeats a key: every call asks for a new link', async () => {
    const mock = stubFetch(json(link), json(link));
    await client().docSigning.createEmbeddedLink(ID, SIGNER);
    await client().docSigning.createEmbeddedLink(ID, SIGNER);
    const [first, second] = calls(mock).map((c) => c.headers['X-Idempotency-Key']);
    expect(first).toMatch(/^[0-9a-f-]{36}$/);
    expect(second).toMatch(/^[0-9a-f-]{36}$/);
    expect(first).not.toBe(second);
  });

  it('encodes both ids into the path', async () => {
    const mock = stubFetch(json(link));
    await client().docSigning.createEmbeddedLink('a/b', 'c?d');
    expect(calls(mock)[0].url).toBe(`${API}/v1/doc-signing/envelopes/a%2Fb/signers/c%3Fd/embedded-link`);
  });

  it('surfaces each refusal with the API\'s reason', async () => {
    const refusals: [number, string, string][] = [
      [404, 'not_found', 'embedded_signing_disabled'],
      [403, 'permission_denied', 'oauth_client_required'],
      [404, 'not_found', 'signer_not_found'],
      [412, 'failed_precondition', 'envelope_not_active'],
      [412, 'failed_precondition', 'embedded_signing_not_allowed'],
      [412, 'failed_precondition', 'signer_not_waiting'],
      [412, 'failed_precondition', 'signer_has_account'],
      [412, 'failed_precondition', 'signer_not_embeddable'],
      [400, 'invalid_argument', 'return_url_invalid'],
      [400, 'invalid_argument', 'return_url_not_allowed'],
    ];
    for (const [status, code, reason] of refusals) {
      stubFetch(apiError(status, code, 'doc-signing: refused', reason));
      await expect(client().docSigning.createEmbeddedLink(ID, SIGNER)).rejects.toMatchObject({
        status,
        code,
        reason,
        retryable: false,
      });
    }
    // A 412 whose body is not the API's envelope still reads as a precondition.
    expect(docSigningErrorFromResponse(412, 'nope').code).toBe('failed_precondition');
  });

  it('a rate-limited call says how long to wait', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce(
        json({ error: { code: 'resource_exhausted', message: 'too many embedded links' } }, 429, {
          'Retry-After': '12',
        }),
      ),
    );
    await expect(client().docSigning.createEmbeddedLink(ID, SIGNER)).rejects.toMatchObject({
      code: 'resource_exhausted',
      retryAfterSeconds: 12,
    });
  });

  it('createEnvelope sends deliverBy and allowEmbeddedSigning unchanged', async () => {
    const mock = stubFetch(json(envelope('draft', { signers: [{ id: SIGNER, deliverBy: 'embedded' }] })));
    const input = {
      documentId: 'doc-1',
      title: 'Order form',
      allowEmbeddedSigning: true,
      signers: [
        {
          signerEmail: 'buyer@example.com',
          deliverBy: 'embedded' as const,
          placements: [{ pageNumber: 1, x: 0.1, y: 0.8, width: 0.3, height: 0.05 }],
        },
      ],
    };
    const created = await client().docSigning.createEnvelope(input);
    expect(calls(mock)[0].body).toEqual(input);
    expect(created.signers?.[0]?.deliverBy).toBe('embedded');
  });

  it('sendForSignature carries deliverBy on a signer and allowEmbeddedSigning on the envelope', async () => {
    const mock = stubFetch(
      json({ id: 'doc-1', pageCount: 1 }),
      json(envelope('draft')),
      json(envelope('active')),
    );
    await client().docSigning.sendForSignature({
      file: new Uint8Array([1]),
      filename: 'a.pdf',
      allowEmbeddedSigning: false,
      signers: [{ signerEmail: 'buyer@example.com', deliverBy: 'email' }],
    });
    const body = calls(mock)[1].body as { allowEmbeddedSigning: boolean; signers: { deliverBy: string }[] };
    expect(body.allowEmbeddedSigning).toBe(false);
    expect(body.signers[0].deliverBy).toBe('email');
  });

  it('verify reads who identified an embedded signer, and the groups', async () => {
    stubFetch(
      json({
        verified: true,
        signers: [
          {
            status: 'signed',
            signatureValid: true,
            assurance: 'embedded_sender_vouched',
            identifiedBy: 'Olive Owner',
            identityStatement: 'Identified by Olive Owner, not by BKey',
            group: 'Board',
          },
        ],
        groups: [{ name: 'Board', threshold: 1, size: 2, met: true, signed: ['Ben'], notSigned: [], summary: '1 of 2 required; 1 signed (Ben)' }],
      }),
    );
    const result = await client().docSigning.verify(ID);
    const assurance: SignerAssurance | null | undefined = result.signers[0].assurance;
    expect(assurance).toBe('embedded_sender_vouched');
    expect(result.signers[0].identityStatement).toBe('Identified by Olive Owner, not by BKey');
    expect(result.groups?.[0]?.summary).toBe('1 of 2 required; 1 signed (Ben)');
  });
});

describe('docSigning templates', () => {
  const TEMPLATE = '7a1b2c3d-1d0a-4a52-9a53-0d6f3f0c8f5e';
  const DOC = '0d6f7a1b-1d0a-4a52-9a53-3f0c8f5e2c3d';
  const summary = {
    id: TEMPLATE,
    ownerDid: 'did:bkey:owner',
    name: 'Lease',
    description: null,
    documentId: DOC,
    signingOrder: 'parallel',
    defaultExpiryDays: 14,
    defaultMessage: null,
    status: 'active',
    source: 'native',
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-01T00:00:00.000Z',
  };
  const roles = [{ key: 'tenant', name: 'Tenant' }];
  const fields = [{ roleKey: 'tenant', pageNumber: 1, x: 0.1, y: 0.8, width: 0.3, height: 0.07 }];
  const template = {
    ...summary,
    roles: [{ id: 'r1', key: 'tenant', name: 'Tenant', role: 'signer', stepOrder: 1 }],
    fields: [{ id: 'f1', ...fields[0], type: 'signature', required: true, label: null, options: null }],
  };

  it('createTemplate posts the template as given, with an idempotency key, and returns it with roles and fields', async () => {
    const mock = stubFetch(json(template));
    const input = { documentId: DOC, name: 'Lease', defaultExpiryDays: 14, roles, fields };
    const created = await client().docSigning.createTemplate(input, { idempotencyKey: 'k1' });
    expect(created.roles[0]).toEqual({ id: 'r1', key: 'tenant', name: 'Tenant', role: 'signer', stepOrder: 1 });
    expect(created.fields[0].roleKey).toBe('tenant');
    const [call] = calls(mock);
    expect(call.url).toBe(`${API}/v1/doc-signing/templates`);
    expect(call.method).toBe('POST');
    expect(call.headers.Authorization).toBe('Bearer tok');
    expect(call.headers['X-Idempotency-Key']).toBe('k1');
    expect(call.body).toEqual(input);
  });

  it('listTemplates sends status and limit and reads the bare array the API answers with', async () => {
    const mock = stubFetch(json([summary]), json([]), json({ items: [summary], nextCursor: 'c1' }));
    const page = await client().docSigning.listTemplates({ status: 'archived', limit: 5 });
    expect(page).toEqual({ items: [summary], nextCursor: null });
    expect(await client().docSigning.listTemplates()).toEqual({ items: [], nextCursor: null });
    expect(await client().docSigning.listTemplates()).toEqual({ items: [summary], nextCursor: 'c1' });
    const [first, second] = calls(mock);
    expect(first.url).toBe(`${API}/v1/doc-signing/templates?status=archived&limit=5`);
    expect(first.method).toBe('GET');
    expect(first.headers['X-Idempotency-Key']).toBeUndefined();
    expect(second.url).toBe(`${API}/v1/doc-signing/templates`);
  });

  it('getTemplate reads one template and encodes the id', async () => {
    const mock = stubFetch(json(template));
    expect(await client().docSigning.getTemplate('a/b')).toEqual(template);
    expect(calls(mock)[0]).toMatchObject({ url: `${API}/v1/doc-signing/templates/a%2Fb`, method: 'GET', body: undefined });
  });

  it('updateTemplate PUTs only what was given, null included, with no idempotency key', async () => {
    const mock = stubFetch(json({ ...template, name: 'Lease 2027', defaultExpiryDays: null }));
    const updated = await client().docSigning.updateTemplate(TEMPLATE, { name: 'Lease 2027', defaultExpiryDays: null });
    expect(updated.name).toBe('Lease 2027');
    const [call] = calls(mock);
    expect(call.url).toBe(`${API}/v1/doc-signing/templates/${TEMPLATE}`);
    expect(call.method).toBe('PUT');
    expect(call.headers['Content-Type']).toBe('application/json');
    expect(call.headers['X-Idempotency-Key']).toBeUndefined();
    expect(call.body).toEqual({ name: 'Lease 2027', defaultExpiryDays: null });
  });

  it('archiveTemplate and unarchiveTemplate post with no body and return the new status', async () => {
    const mock = stubFetch(json({ id: TEMPLATE, status: 'archived' }), json({ id: TEMPLATE, status: 'active' }));
    expect(await client().docSigning.archiveTemplate(TEMPLATE)).toEqual({ id: TEMPLATE, status: 'archived' });
    expect(await client().docSigning.unarchiveTemplate(TEMPLATE)).toEqual({ id: TEMPLATE, status: 'active' });
    const [archive, unarchive] = calls(mock);
    expect(archive).toMatchObject({ url: `${API}/v1/doc-signing/templates/${TEMPLATE}/archive`, method: 'POST', body: undefined });
    expect(unarchive).toMatchObject({ url: `${API}/v1/doc-signing/templates/${TEMPLATE}/unarchive`, method: 'POST', body: undefined });
    expect(archive.headers['Content-Type']).toBeUndefined();
  });

  it('deleteTemplate sends DELETE with the bearer and no body', async () => {
    const mock = stubFetch(json({ id: TEMPLATE, deleted: true }));
    expect(await client().docSigning.deleteTemplate(TEMPLATE)).toEqual({ id: TEMPLATE, deleted: true });
    const [call] = calls(mock);
    expect(call).toMatchObject({ url: `${API}/v1/doc-signing/templates/${TEMPLATE}`, method: 'DELETE', body: undefined });
    expect(call.headers.Authorization).toBe('Bearer tok');
    expect(call.headers['X-Idempotency-Key']).toBeUndefined();
  });

  it('useTemplate posts the recipients by role and returns the envelope; activate is sent only when asked', async () => {
    const made = envelope('draft', { metadata: { templateId: TEMPLATE } });
    const mock = stubFetch(json(made), json(envelope('active')));
    const recipients = [{ roleKey: 'tenant', signerEmail: 'ada@example.com', name: 'Ada' }];
    const draft = await client().docSigning.useTemplate(TEMPLATE, { recipients });
    expect(draft.status).toBe('draft');
    expect(draft.metadata).toEqual({ templateId: TEMPLATE });
    const sent = await client().docSigning.useTemplate(
      TEMPLATE,
      { recipients, title: 'Lease 12', message: 'Please sign', expiresInDays: 7, activate: true },
      { idempotencyKey: 'use-1' },
    );
    expect(sent.status).toBe('active');
    const [first, second] = calls(mock);
    expect(first.url).toBe(`${API}/v1/doc-signing/templates/${TEMPLATE}/use`);
    expect(first.method).toBe('POST');
    expect(first.body).toEqual({ recipients });
    expect(first.headers['X-Idempotency-Key']).toMatch(/^[0-9a-f-]{36}$/);
    expect(second.body).toEqual({ recipients, title: 'Lease 12', message: 'Please sign', expiresInDays: 7, activate: true });
    expect(second.headers['X-Idempotency-Key']).toBe('use-1');
  });

  it("reads the API's refusals: its own reason when it sends one, and a missing template by its message", async () => {
    const refusals: [Response, string, string][] = [
      [apiError(404, 'not_found', 'doc-signing: template not found'), 'not_found', 'template_not_found'],
      [apiError(412, 'failed_precondition', 'doc-signing: template is archived', 'template_archived'), 'failed_precondition', 'template_archived'],
      [apiError(412, 'failed_precondition', 'doc-signing: an account keeps at most 200 templates', 'template_limit'), 'failed_precondition', 'template_limit'],
      [apiError(400, 'invalid_argument', 'doc-signing: sequential signing needs the signer steps numbered 1, 2, 3 with none skipped (got 1, 3)', 'template_step_gap'), 'invalid_argument', 'template_step_gap'],
      [apiError(404, 'not_found', 'doc-signing: document not found'), 'not_found', 'document_not_found'],
    ];
    for (const [response, code, reason] of refusals) {
      stubFetch(response);
      const err = await client()
        .docSigning.useTemplate(TEMPLATE, { recipients: [{ roleKey: 'tenant', signerEmail: 'ada@example.com' }] })
        .catch((e: unknown) => e);
      expect(err).toBeInstanceOf(DocSigningError);
      expect([(err as DocSigningError).code, (err as DocSigningError).reason]).toEqual([code, reason]);
      expect((err as DocSigningError).retryable).toBe(false);
    }
    // A role refused by the envelope's own rules has no reason: the message says which role.
    stubFetch(apiError(400, 'invalid_argument', 'doc-signing: signer role tenant needs a recipient'));
    const noRecipient = await client().docSigning.useTemplate(TEMPLATE, { recipients: [] }).catch((e: unknown) => e);
    expect(noRecipient).toMatchObject({ code: 'invalid_argument', reason: undefined, message: 'doc-signing: signer role tenant needs a recipient' });
  });

  it('assertCompositeIdempotencyKey leaves room for a suffix of 8 and says which key it refused', () => {
    expect(() => assertCompositeIdempotencyKey(undefined, 'key')).not.toThrow();
    expect(() => assertCompositeIdempotencyKey('k'.repeat(120), 'key')).not.toThrow();
    for (const bad of ['k'.repeat(121), '', 'a\nb']) {
      expect(() => assertCompositeIdempotencyKey(bad, '--idempotency-key'), bad).toThrow(
        expect.objectContaining({ reason: 'invalid_idempotency_key', message: '--idempotency-key must be 1-120 printable ASCII characters' }),
      );
    }
  });

  it('a 2xx without JSON is a failure for every template call', async () => {
    for (const call of [
      () => client().docSigning.getTemplate(TEMPLATE),
      () => client().docSigning.deleteTemplate(TEMPLATE),
      () => client().docSigning.updateTemplate(TEMPLATE, { name: 'x' }),
    ]) {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('', { status: 200 })));
      await expect(call()).rejects.toMatchObject({ code: 'internal', reason: 'invalid_response' });
    }
  });
});

describe('docSigning.getCertificate', () => {
  const PDF = new TextEncoder().encode('%PDF-1.7\ncertificate');
  const pdf = (headers: Record<string, string> = {}) =>
    new Response(PDF, { status: 200, headers: { 'Content-Type': 'application/pdf', ...headers } });

  it('reads the PDF with the bearer and returns its bytes, the name the server gave and the content type', async () => {
    const mock = stubFetch(
      pdf({ 'Content-Disposition': `attachment; filename="certificate-of-completion-${ID}.pdf"`, 'Cache-Control': 'no-store' }),
      pdf({ 'Content-Type': 'application/pdf; charset=binary' }),
    );
    const cert = await client().docSigning.getCertificate(ID);
    expect(Buffer.from(cert.bytes).equals(Buffer.from(PDF))).toBe(true);
    expect(cert.filename).toBe(`certificate-of-completion-${ID}.pdf`);
    expect(cert.contentType).toBe('application/pdf');
    // No name from the server: the same name, made here; the id in the path is encoded.
    const other = await client().docSigning.getCertificate('a/b');
    expect([other.filename, other.contentType]).toEqual(['certificate-of-completion-a/b.pdf', 'application/pdf']);
    const [call, second] = mock.mock.calls;
    expect(String(call[0])).toBe(`${API}/v1/doc-signing/envelopes/${ID}/certificate`);
    expect(call[1].method).toBe('GET');
    expect(call[1].headers.Authorization).toBe('Bearer tok');
    expect(call[1].headers.Accept).toBe('application/pdf, application/json');
    expect(call[1].headers['X-Idempotency-Key']).toBeUndefined();
    expect(String(second[0])).toBe(`${API}/v1/doc-signing/envelopes/a%2Fb/certificate`);
  });

  it('refuses a 2xx that is not a PDF', async () => {
    for (const body of ['<html>gateway</html>', '', '{"ok":true}']) {
      stubFetch(new Response(body, { status: 200 }));
      const err = await client().docSigning.getCertificate(ID).catch((e: unknown) => e);
      expect(err, body).toMatchObject({ name: 'DocSigningError', code: 'internal', reason: 'invalid_response' });
    }
  });

  it("reads the API's refusals as every other call does", async () => {
    const refusals: [Response, string, string | undefined, boolean][] = [
      [apiError(412, 'failed_precondition', 'doc-signing: envelope is not completed'), 'failed_precondition', 'not_completed', false],
      [apiError(404, 'not_found', 'doc-signing: envelope not found'), 'not_found', 'envelope_not_found', false],
      [apiError(403, 'permission_denied', 'doc-signing: not authorized for this envelope'), 'permission_denied', 'not_authorized', false],
      [apiError(403, 'permission_denied', 'missing scope: docsign:read'), 'permission_denied', undefined, false],
      [apiError(503, 'unavailable', 'doc-signing: the certificate cannot be sealed right now; try again later'), 'unavailable', undefined, true],
      [json({ error: { code: 'resource_exhausted', message: 'too many requests' } }, 429, { 'Retry-After': '30' }), 'resource_exhausted', undefined, true],
    ];
    for (const [response, code, reason, retryable] of refusals) {
      stubFetch(response);
      const err = (await client().docSigning.getCertificate(ID).catch((e: unknown) => e)) as DocSigningError;
      expect(err).toBeInstanceOf(DocSigningError);
      expect([err.code, err.reason, err.retryable], err.message).toEqual([code, reason, retryable]);
    }
  });
});

describe('docSigning bulk send', () => {
  const BATCH = '9a53c0de-1d0a-4a52-9a53-0d6f3f0c8f5e';
  const batch = (extra: Record<string, unknown> = {}) => ({
    id: BATCH,
    templateId: ID,
    status: 'processing',
    title: null,
    message: null,
    expiresInDays: null,
    totalRows: 2,
    acceptedRows: 2,
    counts: { pending: 2, sent: 0, failed: 0, canceled: 0 },
    createdAt: '2026-12-01T00:00:00.000Z',
    canceledAt: null,
    completedAt: null,
    ...extra,
  });
  const rows = [
    { recipients: [{ signerEmail: 'ada@example.com', name: 'Ada' }] },
    { recipients: [{ roleKey: 'tenant', signerDid: 'did:bkey:ben' }], message: 'Hello Ben' },
  ];

  it('bulkSend posts the rows as given, with the idempotency key, and returns the bulk send', async () => {
    const mock = stubFetch(json(batch({ skipped: [] })), json(batch({ skipped: [] })));
    const made = await client().docSigning.bulkSend(ID, { rows });
    expect(made).toMatchObject({ id: BATCH, status: 'processing', skipped: [] });
    await client().docSigning.bulkSend(
      'a/b',
      { rows, title: 'Lease', message: 'Please sign', expiresInDays: 7, skipInvalid: true },
      { idempotencyKey: 'bulk-1' },
    );
    const [first, second] = calls(mock);
    expect(first.url).toBe(`${API}/v1/doc-signing/templates/${ID}/bulk-sends`);
    expect(first.method).toBe('POST');
    expect(first.body).toEqual({ rows });
    expect(first.headers['X-Idempotency-Key']).toMatch(/^[0-9a-f-]{36}$/);
    expect(second.url).toBe(`${API}/v1/doc-signing/templates/a%2Fb/bulk-sends`);
    expect(second.body).toEqual({ rows, title: 'Lease', message: 'Please sign', expiresInDays: 7, skipInvalid: true });
    expect(second.headers['X-Idempotency-Key']).toBe('bulk-1');
  });

  it("refuses a list past the server's limits without calling the API", async () => {
    const mock = stubFetch();
    const row = rows[0]!;
    const long = { recipients: [{ signerEmail: 'ada@example.com' }], message: 'm'.repeat(2000) };
    const lists: [unknown[], RegExp][] = [
      [[], /at least one row/],
      [Array.from({ length: BULK_SEND_LIMITS.maxRows + 1 }, () => row), /at most 500 rows; got 501/],
      // 500 rows, but more JSON than the route reads.
      [Array.from({ length: 500 }, () => ({ ...long, recipients: Array.from({ length: 20 }, () => ({ signerEmail: `${'a'.repeat(240)}@example.com`, name: 'n'.repeat(200) })) })), /at most 4194304 bytes/],
    ];
    for (const [list, message] of lists) {
      const err = await client().docSigning.bulkSend(ID, { rows: list as never }).catch((e: unknown) => e);
      expect(err).toMatchObject({ code: 'invalid_argument', reason: 'bulk_send_rows_invalid' });
      expect((err as Error).message).toMatch(message);
    }
    expect(mock).not.toHaveBeenCalled();
    stubFetch(json(batch({ skipped: [] })));
    await expect(
      client().docSigning.bulkSend(ID, { rows: Array.from({ length: BULK_SEND_LIMITS.maxRows }, () => row) }),
    ).resolves.toMatchObject({ id: BATCH });
  });

  it('a refused list carries the rows that are wrong; malformed entries are left out', async () => {
    const problems = [
      { rowIndex: 1, role: 'tenant', reason: 'signer role tenant needs a recipient' },
      { rowIndex: 3, role: null, reason: 'same recipients as row 0' },
    ];
    stubFetch(
      json(
        {
          success: false,
          error: { code: 'invalid_argument', message: 'doc-signing: 2 of 4 rows cannot be sent; nothing was queued', reason: 'bulk_send_rows_invalid' },
          problems: [...problems, { rowIndex: 'x', reason: 'bad' }, null, { rowIndex: 2 }],
        },
        400,
      ),
    );
    const err = (await client().docSigning.bulkSend(ID, { rows }).catch((e: unknown) => e)) as DocSigningError;
    expect(err).toBeInstanceOf(DocSigningError);
    expect([err.code, err.reason, err.retryable]).toEqual(['invalid_argument', 'bulk_send_rows_invalid', false]);
    expect(err.problems).toEqual(problems);
    // Every other error has none.
    expect(docSigningErrorFromResponse(404, { error: { message: 'doc-signing: envelope not found' } }).problems).toBeUndefined();
  });

  it("reads the API's other refusals; a switched-off deployment and the daily cap are not retryable", async () => {
    const refusals: [Response, string, string | undefined, boolean][] = [
      [apiError(503, 'unavailable', 'doc-signing: bulk send is disabled on this deployment'), 'unavailable', 'bulk_send_disabled', false],
      [apiError(429, 'resource_exhausted', 'doc-signing: an account sends at most 2000 bulk rows in 24 hours; 1990 used, 20 asked for', 'bulk_send_daily_cap'), 'resource_exhausted', 'bulk_send_daily_cap', false],
      [apiError(404, 'not_found', 'doc-signing: bulk send not found'), 'not_found', 'bulk_send_not_found', false],
      [apiError(404, 'not_found', 'doc-signing: template not found'), 'not_found', 'template_not_found', false],
      [apiError(503, 'unavailable', 'upstream'), 'unavailable', undefined, true],
    ];
    for (const [response, code, reason, retryable] of refusals) {
      stubFetch(response);
      const err = (await client().docSigning.getBulkSend(ID, BATCH).catch((e: unknown) => e)) as DocSigningError;
      expect([err.code, err.reason, err.retryable], err.message).toEqual([code, reason, retryable]);
    }
  });

  it('listBulkSends refuses a 2xx it cannot read rather than answering an empty list', async () => {
    for (const body of [{ unexpected: true }, { items: 'none' }, 'text']) {
      stubFetch(json(body));
      const err = await client().docSigning.listBulkSends(ID).catch((e: unknown) => e);
      expect(err, JSON.stringify(body)).toMatchObject({ name: 'DocSigningError', code: 'internal', reason: 'invalid_response' });
    }
    stubFetch(json([]));
    expect(await client().docSigning.listBulkSends(ID)).toEqual([]);
  });

  it('getBulkSend, listBulkSends and cancelBulkSend call their routes', async () => {
    const detail = batch({ rows: [{ rowIndex: 0, status: 'sent', recipients: [], message: null, envelopeId: 'e1', failureReason: null }], nextAfter: 0 });
    const mock = stubFetch(json(detail), json(detail), json([batch()]), json({ items: [batch(), batch()] }), json(batch({ status: 'canceled' })));
    const docs = client().docSigning;
    expect(await docs.getBulkSend(ID, BATCH)).toMatchObject({ id: BATCH, nextAfter: 0 });
    await docs.getBulkSend(ID, 'x/y', { status: 'failed', after: 0, limit: 200 });
    expect(await docs.listBulkSends(ID, { limit: 5 })).toHaveLength(1);
    expect(await docs.listBulkSends(ID)).toHaveLength(2);
    expect(await docs.cancelBulkSend(ID, BATCH)).toMatchObject({ status: 'canceled' });
    const made = calls(mock);
    const base = `${API}/v1/doc-signing/templates/${ID}/bulk-sends`;
    expect(made.map((c) => `${c.method} ${c.url}`)).toEqual([
      `GET ${base}/${BATCH}`,
      `GET ${base}/x%2Fy?status=failed&after=0&limit=200`,
      `GET ${base}?limit=5`,
      `GET ${base}`,
      `POST ${base}/${BATCH}/cancel`,
    ]);
    expect(made[0]!.headers['X-Idempotency-Key']).toBeUndefined();
    expect(made[4]!.headers['X-Idempotency-Key']).toMatch(/^[0-9a-f-]{36}$/);
  });
});
