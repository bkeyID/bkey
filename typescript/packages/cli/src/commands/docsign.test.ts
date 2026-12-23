// copyright © 2025-2026 bkey inc. all rights reserved.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DocSigningError, DocSigningIncompleteError, DocSigningTimeoutError } from '@bkey/sdk';
import type { Envelope } from '@bkey/sdk';
import { buildDocsignCommand, type DocsignDeps } from './docsign.js';
import { matchFingerprint, parseSigner, sha256Hex } from '../lib/docsign.js';

const ID = '3f0c8f5e-1d0a-4a52-9a53-0d6f7a1b2c3d';
const PDF = Buffer.from('%PDF-1.7\n%test\n');

class Exit extends Error {
  constructor(readonly code: number) {
    super(`exit ${code}`);
  }
}

const envelope = (status: string, extra: Partial<Envelope> = {}): Envelope =>
  ({
    id: ID,
    title: 'NDA',
    status,
    createdAt: '2026-12-01T00:00:00.000Z',
    expiresAt: '2026-12-31T00:00:00.000Z',
    completedAt: null,
    voidedAt: null,
    voidReason: null,
    signers: [
      {
        id: 's1',
        signerEmail: 'alex@example.com',
        signerDid: null,
        signerName: 'Alex',
        role: 'signer',
        status: 'notified',
        signedAt: null,
        rejectedAt: null,
      },
    ],
    ...extra,
  }) as unknown as Envelope;

const verification = (verified: boolean) => ({
  verified,
  signingRequestBundleId: ID,
  title: 'NDA',
  completedAt: '2026-12-02T00:00:00.000Z',
  sha256Hash: 'a'.repeat(64),
  documentHash: sha256Hex(PDF),
  signatureProof: {},
  signers: [
    {
      signerDid: 'did:bkey:alex',
      signerName: 'Alex',
      role: 'signer',
      status: 'signed',
      signedAt: '2026-12-02T00:00:00.000Z',
      signatureValid: verified,
      signatureFailure: verified ? null : 'payload_mismatch',
    },
  ],
});

function harness() {
  const api = {
    sendForSignature: vi.fn(),
    waitForCompletion: vi.fn(),
    get: vi.fn(),
    list: vi.fn(),
    void: vi.fn(),
    auditTrail: vi.fn(),
    downloadUrl: vi.fn(),
    verify: vi.fn(),
  };
  const out: string[] = [];
  const err: string[] = [];
  const apiOpts: unknown[] = [];
  const fetchMock = vi.fn();
  const publicApi = vi.fn(() => api);
  const deps = {
    api: (opts: unknown) => {
      apiOpts.push(opts);
      return api;
    },
    publicApi,
    fetch: fetchMock,
    out: (line: string) => out.push(line),
    err: (line: string) => err.push(line),
    exit: (code: number): never => {
      throw new Exit(code);
    },
  } as unknown as DocsignDeps;

  /** Run `bkey docsign …`; resolves with the exit code (0 when it returned). */
  const run = async (...argv: string[]): Promise<number> => {
    const command = buildDocsignCommand(deps);
    command.exitOverride();
    command.configureOutput({ writeErr: (s) => err.push(s), writeOut: (s) => out.push(s) });
    for (const sub of command.commands) {
      sub.exitOverride();
      sub.configureOutput({ writeErr: (s) => err.push(s), writeOut: (s) => out.push(s) });
    }
    try {
      await command.parseAsync(argv, { from: 'user' });
      return 0;
    } catch (e) {
      if (e instanceof Exit) return e.code;
      // commander's own exit (bad option, missing argument).
      const code = (e as { exitCode?: number }).exitCode;
      if (typeof code === 'number') return code;
      throw e;
    }
  };
  const json = (): any => JSON.parse(out.join('\n'));
  return { api, out, err, apiOpts, fetchMock, publicApi, run, json };
}

let dir: string;
let pdfPath: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'bkey-docsign-'));
  pdfPath = join(dir, 'nda.pdf');
  writeFileSync(pdfPath, PDF);
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('parseSigner', () => {
  it('reads an email, a DID, and a name in front of either', () => {
    expect(parseSigner('alex@example.com')).toEqual({ signerEmail: 'alex@example.com' });
    expect(parseSigner('did:bkey:abc')).toEqual({ signerDid: 'did:bkey:abc' });
    expect(parseSigner('Alex Doe <alex@example.com>')).toEqual({
      signerEmail: 'alex@example.com',
      signerName: 'Alex Doe',
    });
    expect(parseSigner('"Alex" <did:bkey:abc>')).toEqual({
      signerDid: 'did:bkey:abc',
      signerName: 'Alex',
    });
  });

  it('rejects what is neither', () => {
    expect(() => parseSigner('alex')).toThrow('expected an email address or a DID');
    expect(() => parseSigner('Alex <>')).toThrow('Invalid --signer');
  });
});

describe('matchFingerprint', () => {
  it('tells the signed copy from the original from neither, ignoring case', () => {
    const v = { sha256Hash: 'AA', documentHash: 'bb' };
    expect(matchFingerprint('aa', v)).toBe('signed_copy');
    expect(matchFingerprint('BB', v)).toBe('original');
    expect(matchFingerprint('cc', v)).toBe('none');
    expect(matchFingerprint('cc', { sha256Hash: 'aa', documentHash: null })).toBe('none');
  });
});

describe('bkey docsign send', () => {
  it('sends the file to every signer and prints the id', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({
      document: { id: 'doc-1' },
      envelope: envelope('active'),
    });
    const code = await h.run(
      'send', pdfPath,
      '--signer', 'Alex <alex@example.com>',
      '--signer', 'did:bkey:sam',
      '--message', 'Please sign',
      '--expires-in-days', '7',
      '--idempotency-key', 'k1',
    );

    expect(code).toBe(0);
    const [input, callOpts] = h.api.sendForSignature.mock.calls[0];
    expect(Buffer.from(input.file).equals(PDF)).toBe(true);
    expect(input).toMatchObject({
      filename: 'nda.pdf',
      description: 'Please sign',
      expiresInDays: 7,
      signingOrder: undefined,
      signers: [
        { signerEmail: 'alex@example.com', signerName: 'Alex' },
        { signerDid: 'did:bkey:sam' },
      ],
    });
    expect(callOpts).toEqual({ idempotencyKey: 'k1' });
    expect(h.out[0]).toBe(`Sent for signature: ${ID}`);
    expect(h.out.join('\n')).toContain(`bkey docsign status ${ID}`);
    expect(h.api.waitForCompletion).not.toHaveBeenCalled();
  });

  it('--sequential orders the signers as given', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    await h.run('send', pdfPath, '--signer', 'a@example.com', '--signer', 'b@example.com', '--sequential');
    const [input] = h.api.sendForSignature.mock.calls[0];
    expect(input.signingOrder).toBe('sequential');
    expect(input.signers.map((s: { stepOrder: number }) => s.stepOrder)).toEqual([1, 2]);
  });

  it('--json prints the envelope and document', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({
      document: { id: 'doc-1' },
      envelope: envelope('active'),
    });
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--json')).toBe(0);
    expect(h.json()).toMatchObject({ envelope: { id: ID, status: 'active' }, document: { id: 'doc-1' } });
  });

  it('passes the principal flags to the client', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    await h.run('send', pdfPath, '--signer', 'a@example.com', '--agent', '--profile', 'ci');
    expect(h.apiOpts[0]).toEqual({ agent: true, human: undefined, profile: 'ci' });
  });

  it('exits 1 without calling the API for a missing file, a non-PDF, or no signer', async () => {
    const h = harness();
    expect(await h.run('send', join(dir, 'nope.pdf'), '--signer', 'a@example.com')).toBe(1);
    const txt = join(dir, 'notes.txt');
    writeFileSync(txt, 'hello');
    expect(await h.run('send', txt, '--signer', 'a@example.com')).toBe(1);
    expect(await h.run('send', pdfPath)).toBe(1);
    expect(await h.run('send', pdfPath, '--signer', 'not-an-address')).toBe(1);
    expect(h.err).toEqual([
      expect.stringContaining('No such file'),
      expect.stringContaining('is not a PDF'),
      expect.stringContaining('At least one --signer'),
      expect.stringContaining('Invalid --signer'),
    ]);
    expect(h.api.sendForSignature).not.toHaveBeenCalled();
  });

  it('rejects a bad --expires-in-days', async () => {
    const h = harness();
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--expires-in-days', '0')).toBe(1);
    expect(h.err.join('')).toContain('positive whole number');
    expect(h.api.sendForSignature).not.toHaveBeenCalled();
  });

  it('--wait returns 0 once completed', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    h.api.waitForCompletion.mockResolvedValue(
      envelope('completed', { completedAt: '2026-12-02T00:00:00.000Z' }),
    );
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--wait', '--timeout', '60')).toBe(0);
    expect(h.api.waitForCompletion).toHaveBeenCalledWith(ID, { timeoutMs: 60_000 });
    expect(h.out.join('\n')).toContain('Completed: 2026-12-02T00:00:00.000Z');
  });

  it('--wait exits 1 on timeout and says the request stays open', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    h.api.waitForCompletion.mockRejectedValue(new DocSigningTimeoutError('not in time'));
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--wait')).toBe(1);
    expect(h.err).toEqual([expect.stringContaining(`bkey docsign status ${ID}`)]);
  });

  it('--wait exits 1 when the request is voided, and --json keeps the id', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    h.api.waitForCompletion.mockRejectedValue(new DocSigningIncompleteError(envelope('voided')));
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--wait', '--json')).toBe(1);
    expect(h.json()).toMatchObject({
      envelope_id: ID,
      error: { code: 'failed_precondition', reason: 'envelope_voided' },
    });
  });
});

describe('bkey docsign status / list / void / audit', () => {
  it('status prints the envelope and its signers', async () => {
    const h = harness();
    h.api.get.mockResolvedValue(envelope('active'));
    expect(await h.run('status', ID)).toBe(0);
    expect(h.api.get).toHaveBeenCalledWith(ID);
    const text = h.out.join('\n');
    expect(text).toContain('Status:  active');
    expect(text).toContain('notified Alex <alex@example.com>');
  });

  it('status --json prints the envelope as the API returned it', async () => {
    const h = harness();
    h.api.get.mockResolvedValue(envelope('completed'));
    await h.run('status', ID, '--json');
    expect(h.json()).toMatchObject({ id: ID, status: 'completed' });
  });

  it('an API error exits 1 with the message; --json carries code and reason', async () => {
    const error = new DocSigningError('not_found', 'doc-signing: envelope not found', {
      status: 404,
      reason: 'envelope_not_found',
    });
    const h = harness();
    h.api.get.mockRejectedValue(error);
    expect(await h.run('status', ID)).toBe(1);
    expect(h.err).toEqual(['Failed: doc-signing: envelope not found']);
    expect(h.out).toEqual([]);

    const j = harness();
    j.api.get.mockRejectedValue(error);
    expect(await j.run('status', ID, '--json')).toBe(1);
    expect(j.json()).toEqual({
      error: {
        code: 'not_found',
        reason: 'envelope_not_found',
        status: 404,
        message: 'doc-signing: envelope not found',
      },
    });
  });

  it('an unauthenticated error points at login', async () => {
    const h = harness();
    h.api.get.mockRejectedValue(new DocSigningError('unauthenticated', 'authentication required'));
    expect(await h.run('status', ID)).toBe(1);
    expect(h.err[0]).toContain('bkey auth login');
  });

  it('list passes the filters and prints one row per envelope', async () => {
    const h = harness();
    h.api.list.mockResolvedValue({
      items: [envelope('active'), envelope('completed', { id: 'e2' })],
      nextCursor: null,
    });
    expect(await h.run('list', '--status', 'active', '--limit', '2')).toBe(0);
    expect(h.api.list).toHaveBeenCalledWith({ status: 'active', limit: 2 });
    expect(h.out).toHaveLength(2);
    expect(h.out[0]).toContain(ID);
    expect(h.out[1]).toContain('completed');
  });

  it('list --json prints the page; an empty list says so; a bad status exits 1', async () => {
    const h = harness();
    h.api.list.mockResolvedValue({ items: [], nextCursor: null });
    await h.run('list', '--json');
    expect(h.json()).toEqual({ items: [], nextCursor: null });

    const e = harness();
    e.api.list.mockResolvedValue({ items: [], nextCursor: null });
    await e.run('list');
    expect(e.out).toEqual(['No signature requests found.']);

    const b = harness();
    expect(await b.run('list', '--status', 'signed')).toBe(1);
    expect(b.api.list).not.toHaveBeenCalled();
  });

  it('void passes the reason', async () => {
    const h = harness();
    h.api.void.mockResolvedValue(undefined);
    expect(await h.run('void', ID, '--reason', 'wrong file', '--json')).toBe(0);
    expect(h.api.void).toHaveBeenCalledWith(ID, { reason: 'wrong file' });
    expect(h.json()).toEqual({ id: ID, voided: true });
  });

  it('void exits 1 when the envelope is already completed', async () => {
    const h = harness();
    h.api.void.mockRejectedValue(
      new DocSigningError('failed_precondition', 'doc-signing: cannot void a completed envelope', {
        status: 400,
        reason: 'already_completed',
      }),
    );
    expect(await h.run('void', ID)).toBe(1);
    expect(h.err[0]).toContain('cannot void a completed envelope');
  });

  it('audit prints the trail oldest first', async () => {
    const h = harness();
    h.api.auditTrail.mockResolvedValue([
      { createdAt: '2026-12-02T00:00:00.000Z', eventType: 'signer.signed', actorDid: 'did:bkey:alex' },
      { createdAt: '2026-12-01T00:00:00.000Z', eventType: 'envelope.activated', actorDid: null },
    ]);
    expect(await h.run('audit', ID)).toBe(0);
    expect(h.out).toEqual([
      '2026-12-01T00:00:00.000Z  envelope.activated',
      '2026-12-02T00:00:00.000Z  signer.signed  did:bkey:alex',
    ]);
  });
});

describe('bkey docsign download', () => {
  it('fetches the pre-signed link without credentials and writes the file', async () => {
    const h = harness();
    h.api.downloadUrl.mockResolvedValue({ url: 'https://files.example/x?sig=1', filename: 'nda.pdf', pageCount: 1 });
    h.fetchMock.mockResolvedValue(new Response(PDF));
    const target = join(dir, 'out.pdf');
    expect(await h.run('download', ID, '-o', target, '--json')).toBe(0);

    const [url, init] = h.fetchMock.mock.calls[0];
    expect(url).toBe('https://files.example/x?sig=1');
    expect(init.headers).toBeUndefined();
    expect(readFileSync(target).equals(PDF)).toBe(true);
    expect(h.json()).toEqual({
      id: ID,
      path: target,
      bytes: PDF.length,
      sha256: sha256Hex(PDF),
      signed: false,
    });
  });

  it('refuses to overwrite without --force', async () => {
    const h = harness();
    h.api.downloadUrl.mockResolvedValue({ url: 'https://files.example/x', filename: 'nda.pdf', pageCount: 1 });
    h.fetchMock.mockResolvedValue(new Response(Buffer.from('new')));
    expect(await h.run('download', ID, '-o', pdfPath)).toBe(1);
    expect(h.err[0]).toContain('already exists');
    expect(h.fetchMock).not.toHaveBeenCalled();
    expect(readFileSync(pdfPath).equals(PDF)).toBe(true);

    expect(await h.run('download', ID, '-o', pdfPath, '--force')).toBe(0);
    expect(readFileSync(pdfPath).toString()).toBe('new');
  });

  it('exits 1 and writes nothing when the link fails', async () => {
    const h = harness();
    h.api.downloadUrl.mockResolvedValue({ url: 'https://files.example/x', filename: 'nda.pdf', pageCount: 1 });
    h.fetchMock.mockResolvedValue(new Response('gone', { status: 403 }));
    const target = join(dir, 'out.pdf');
    expect(await h.run('download', ID, '-o', target)).toBe(1);
    expect(h.err[0]).toContain('HTTP 403');
    expect(existsSync(target)).toBe(false);
  });
});

describe('bkey docsign verify', () => {
  it('uses the public client and exits 0 when verified', async () => {
    const h = harness();
    h.api.verify.mockResolvedValue(verification(true));
    expect(await h.run('verify', ID)).toBe(0);
    expect(h.publicApi).toHaveBeenCalledOnce();
    expect(h.apiOpts).toEqual([]);
    expect(h.out[0]).toContain('Verified');
    expect(h.out.join('\n')).toContain('signature valid');
  });

  it('exits 1 when a signature does not check', async () => {
    const h = harness();
    h.api.verify.mockResolvedValue(verification(false));
    expect(await h.run('verify', ID)).toBe(1);
    expect(h.out[0]).toBe('NOT verified.');
    expect(h.out.join('\n')).toContain('signature INVALID (payload_mismatch)');
  });

  it('--file: the original document matches and passes', async () => {
    const h = harness();
    h.api.verify.mockResolvedValue(verification(true));
    expect(await h.run('verify', ID, '--file', pdfPath, '--json')).toBe(0);
    expect(h.json()).toMatchObject({
      ok: true,
      verified: true,
      file: { sha256: sha256Hex(PDF), match: 'original' },
    });
  });

  it('--file: a different file exits 1 even though the envelope verifies', async () => {
    const h = harness();
    h.api.verify.mockResolvedValue(verification(true));
    const other = join(dir, 'other.pdf');
    writeFileSync(other, '%PDF-1.7 tampered');
    expect(await h.run('verify', ID, '--file', other)).toBe(1);
    expect(h.out.join('\n')).toContain('NEITHER');

    const j = harness();
    j.api.verify.mockResolvedValue(verification(true));
    expect(await j.run('verify', ID, '--file', other, '--json')).toBe(1);
    expect(j.json()).toMatchObject({ ok: false, verified: true, file: { match: 'none' } });
  });

  it('a file path in place of the id explains that lookup by hash is not available', async () => {
    const h = harness();
    expect(await h.run('verify', pdfPath)).toBe(1);
    expect(h.err[0]).toContain('cannot look a document up by its hash');
    expect(h.api.verify).not.toHaveBeenCalled();
  });

  it('a request that is not completed exits 1 with a hint', async () => {
    const h = harness();
    h.api.verify.mockRejectedValue(
      new DocSigningError('not_found', 'doc-signing: completed document not found', {
        status: 404,
        reason: 'not_completed',
      }),
    );
    expect(await h.run('verify', ID)).toBe(1);
    expect(h.err[0]).toContain('not every signer has signed yet');
  });
});
