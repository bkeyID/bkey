// copyright © 2025-2026 bkey inc. all rights reserved.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { BKey, BKeyTokenError } from './client.js';
import {
  DocSigningError,
  DocSigningIncompleteError,
  DocSigningTimeoutError,
  MAX_DEFAULT_PLACEMENTS,
  defaultPlacement,
  docSigningErrorFromResponse,
  tokenError,
} from './doc-signing.js';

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
