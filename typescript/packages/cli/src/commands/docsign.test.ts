// copyright © 2025-2026 bkey inc. all rights reserved.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BKey, DocSigningError, DocSigningIncompleteError, DocSigningTimeoutError } from '@bkey/sdk';
import type { Envelope } from '@bkey/sdk';
import { canonicalSha256Hex } from '@bkey/doc-verify';
import { buildDocsignCommand, type DocsignDeps } from './docsign.js';
import { matchFingerprint, parseGroups, parseSigner, publicApiUrl, safePdfName, sha256Hex, writeFileAtomic } from '../lib/docsign.js';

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
    remind: vi.fn(),
    auditTrail: vi.fn(),
    downloadUrl: vi.fn(),
    getCertificate: vi.fn(),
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
    const [a, b, c] = ['a', 'b', 'c'].map((ch) => ch.repeat(64));
    const v = { sha256Hash: a.toUpperCase(), documentHash: b };
    expect(matchFingerprint(a, v)).toBe('signed_copy');
    expect(matchFingerprint(b.toUpperCase(), v)).toBe('original');
    expect(matchFingerprint(c, v)).toBe('none');
  });

  it('a missing, empty or malformed fingerprint never matches', () => {
    const a = 'a'.repeat(64);
    for (const absent of [null, undefined, '', 'aa', 42]) {
      expect(matchFingerprint(a, { sha256Hash: absent, documentHash: absent })).toBe('none');
      expect(matchFingerprint(absent as string, { sha256Hash: absent, documentHash: a })).toBe('none');
    }
    expect(matchFingerprint('', { sha256Hash: '', documentHash: '' })).toBe('none');
    expect(matchFingerprint(a, { sha256Hash: null, documentHash: a })).toBe('original');
  });
});

describe('safePdfName', () => {
  const ID2 = '3F0C8F5E-1D0A-4A52-9A53-0D6F7A1B2C3D';
  it.each([
    ['nda.pdf', 'nda.pdf'],
    ['Mutual NDA.PDF', 'Mutual NDA.pdf'],
    ['../../etc/passwd', 'passwd.pdf'],
    ['..\\..\\windows\\system.ini', 'system.ini.pdf'],
    ['.ssh/authorized_keys', 'authorized_keys.pdf'],
    ['.bashrc', 'bashrc.pdf'],
    ['...', `${ID}.pdf`],
    ['dir/', `${ID}.pdf`],
    ['', `${ID}.pdf`],
    ['a\u0000b\nc.pdf', 'abc.pdf'],
    ['report.pdf.exe', 'report.pdf.exe.pdf'],
  ])('%j → %s', (server, expected) => {
    expect(safePdfName(server, ID)).toBe(expected);
  });

  it.each(['nul.pdf', 'CON.pdf', 'aux', 'prn.txt.pdf', 'COM1.pdf', 'lpt9.pdf', ' nul .pdf', 'x/NUL'])(
    'a Windows device name (%j) falls back to the id',
    (server) => {
      expect(safePdfName(server, ID)).toBe(`${ID}.pdf`);
    },
  );

  it('keeps names that only resemble a device name', () => {
    expect(safePdfName('console.pdf', ID)).toBe('console.pdf');
    expect(safePdfName('com10.pdf', ID)).toBe('com10.pdf');
    expect(safePdfName('null.pdf', ID)).toBe('null.pdf');
  });

  it('bounds the length, lower-cases a UUID fallback, and never trusts a non-UUID id', () => {
    const long = safePdfName('x'.repeat(500) + '.pdf', ID);
    expect(long).toHaveLength(100);
    expect(long.endsWith('.pdf')).toBe(true);
    expect(safePdfName(null, ID2)).toBe(`${ID}.pdf`);
    expect(safePdfName(undefined, '../../evil')).toBe('document.pdf');
  });
});

describe('publicApiUrl', () => {
  const fallback = 'https://api.bkey.id';
  it('prefers the environment, then the human profile, then the agent profile, then production', () => {
    const profiles = { humanApiUrl: 'https://human.example/', agentApiUrl: 'https://agent.example' };
    expect(publicApiUrl({ env: { BKEY_API_URL: 'https://env.example/' }, ...profiles, fallback })).toBe('https://env.example');
    expect(publicApiUrl({ env: { BKEY_BASE_URL: 'https://old.example' }, ...profiles, fallback })).toBe('https://old.example');
    expect(publicApiUrl({ env: {}, ...profiles, fallback })).toBe('https://human.example');
    expect(publicApiUrl({ env: {}, humanApiUrl: null, agentApiUrl: 'https://agent.example', fallback })).toBe('https://agent.example');
    expect(publicApiUrl({ env: {}, fallback })).toBe(fallback);
  });
});

describe('not logged in (the real credential lookup, empty home directory)', () => {
  const saved = { ...process.env };
  let home: string;
  let real: typeof import('./docsign.js');

  beforeEach(async () => {
    home = mkdtempSync(join(tmpdir(), 'bkey-home-'));
    for (const key of ['BKEY_ACCESS_TOKEN', 'BKEY_CLIENT_ID', 'BKEY_CLIENT_SECRET', 'BKEY_PROFILE', 'BKEY_MODE']) {
      delete process.env[key];
    }
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    // The profile store fixes its directory when first imported, so the
    // modules are loaded afresh with HOME pointing at the empty directory.
    // Nothing here reads the real ~/.bkey.
    vi.resetModules();
    real = await import('./docsign.js');
    const { homedir } = await import('node:os');
    expect(homedir()).toBe(home);
  });

  afterEach(() => {
    // Key by key: replacing process.env itself would detach it from the process.
    for (const key of Object.keys(process.env)) {
      if (!(key in saved)) delete process.env[key];
    }
    Object.assign(process.env, saved);
    vi.resetModules();
    rmSync(home, { recursive: true, force: true });
  });

  const runReal = async (...argv: string[]) => {
    const out: string[] = [];
    const err: string[] = [];
    // Only output and exit are replaced: `api` is the real default.
    const command = real.buildDocsignCommand({
      out: (l) => out.push(l),
      err: (l) => err.push(l),
      exit: (code: number): never => {
        throw new Exit(code);
      },
    });
    const code = await command.parseAsync(argv, { from: 'user' }).then(
      () => 0,
      (e) => (e instanceof Exit ? e.code : Promise.reject(e)),
    );
    return { out, err, code };
  };

  it('says why, for each principal', () => {
    expect(real.missingCredentials({})).toContain('no default human profile');
    expect(real.missingCredentials({ agent: true })).toContain('bkey auth setup-agent');
    expect(real.missingCredentials({ profile: 'work' })).toContain('No human profile named "work"');
    process.env.BKEY_ACCESS_TOKEN = 'tok';
    expect(real.missingCredentials({})).toBeNull();
  });

  it.each([
    ['status', ID],
    ['list'],
    ['void', ID],
    ['audit', ID],
    ['download', ID],
  ])('%s --json prints one JSON error object and exits 1', async (...argv) => {
    const res = await runReal(...argv.filter(Boolean), '--json');
    expect(res.code).toBe(1);
    expect(res.out).toHaveLength(1);
    expect(JSON.parse(res.out[0]!)).toEqual({
      error: {
        code: 'unauthenticated',
        message: 'Not logged in: no default human profile. Run `bkey auth login` first.',
      },
    });
    expect(res.err).toEqual([]);
  });

  it('send --json does the same, and without --json the reason goes to stderr', async () => {
    const res = await runReal('send', pdfPath, '--signer', 'a@example.com', '--json');
    expect(res.code).toBe(1);
    expect(JSON.parse(res.out.join('\n')).error.code).toBe('unauthenticated');

    const plain = await runReal('status', ID);
    expect(plain.code).toBe(1);
    expect(plain.out).toEqual([]);
    expect(plain.err).toEqual(['Failed: Not logged in: no default human profile. Run `bkey auth login` first.']);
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
    expect(h.json()).toMatchObject({
      envelope_id: ID,
      sent: true,
      envelope: { id: ID, status: 'active' },
      document: { id: 'doc-1' },
    });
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
      expect.stringContaining('At least one --signer or --group is required'),
      expect.stringContaining('Invalid --signer'),
    ]);
    expect(h.api.sendForSignature).not.toHaveBeenCalled();
  });

  it.each(['0', '-1', '1e2', '0x10', '14.0', '1.5', ' 7', '366', '99999', 'abc', ''])(
    'rejects --expires-in-days %j',
    async (value) => {
      const h = harness();
      expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--expires-in-days', value)).toBe(1);
      expect(h.err.join('')).toContain('whole number from 1 to 365');
      expect(h.api.sendForSignature).not.toHaveBeenCalled();
    },
  );

  it.each([['1', 1], ['365', 365]])('accepts --expires-in-days %s', async (value, n) => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--expires-in-days', value)).toBe(0);
    expect(h.api.sendForSignature.mock.calls[0][0].expiresInDays).toBe(n);
  });

  describe('--wait --json prints exactly one JSON object with the id', () => {
    const cases: [string, () => unknown, number, Record<string, unknown>][] = [
      [
        'success',
        () => envelope('completed'),
        0,
        { completed: true, envelope: { status: 'completed' } },
      ],
      [
        'timeout',
        () => new DocSigningTimeoutError('not in time', envelope('active')),
        1,
        { completed: false, envelope: { status: 'active' }, error: { code: 'timeout' } },
      ],
      [
        'incomplete',
        () => new DocSigningIncompleteError(envelope('expired')),
        1,
        { completed: false, error: { code: 'failed_precondition', reason: 'envelope_expired' } },
      ],
      [
        'network',
        () => new DocSigningError('network', 'Could not reach the BKey API'),
        1,
        { completed: false, error: { code: 'network' } },
      ],
      [
        'unexpected error',
        () => new TypeError("Cannot read properties of undefined (reading 'status')"),
        1,
        { completed: false, error: { code: 'error' } },
      ],
    ];

    it.each(cases)('%s', async (_name, outcome, code, expected) => {
      const h = harness();
      h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
      const result = outcome();
      if (result instanceof Error) h.api.waitForCompletion.mockRejectedValue(result);
      else h.api.waitForCompletion.mockResolvedValue(result);

      expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--wait', '--json')).toBe(code);
      // One printJson call, and the whole of stdout parses as one object.
      expect(h.out).toHaveLength(1);
      expect(h.json()).toMatchObject({ envelope_id: ID, sent: true, ...expected });
      expect(h.err).toEqual([]);
    });
  });

  it('--wait without --json: a network failure exits 1 and says the request stays open', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    h.api.waitForCompletion.mockRejectedValue(new DocSigningError('network', 'Could not reach the BKey API'));
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--wait')).toBe(1);
    expect(h.err.join('\n')).toContain(`bkey docsign status ${ID}`);
  });

  it('--json: a failure before anything was created is one object too', async () => {
    const h = harness();
    h.api.sendForSignature.mockRejectedValue(new DocSigningError('network', 'down'));
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', '--wait', '--json')).toBe(1);
    expect(h.out).toHaveLength(1);
    expect(h.json()).toEqual({ error: { code: 'network', message: 'down' } });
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

describe('bkey docsign send --fields', () => {
  const box = { pageNumber: 1, x: 0.1, y: 0.5, width: 0.3, height: 0.04 };
  const company = { type: 'text', label: 'Company', ...box };
  const agree = { type: 'checkbox', required: false, ...box };
  const fieldsFile = (value: unknown): string => {
    const path = join(dir, 'fields.json');
    writeFileSync(path, typeof value === 'string' ? value : JSON.stringify(value));
    return path;
  };

  it("gives each signer the fields under their address, whatever its capitals, and group members theirs", async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    const file = fieldsFile({ 'Alex@Example.com': [company, agree], 'did:bkey:sam': [], 'ben@example.com': [agree] });
    expect(
      await h.run('send', pdfPath, '--signer', 'Alex <alex@example.com>', '--signer', 'did:bkey:sam', '--group', 'Board:1:ben@example.com,cy@example.com', '--fields', file),
    ).toBe(0);
    expect(h.api.sendForSignature.mock.calls[0][0].signers).toEqual([
      { signerEmail: 'alex@example.com', signerName: 'Alex', fields: [company, agree] },
      { signerDid: 'did:bkey:sam' },
      { signerEmail: 'ben@example.com', group: 'g1', fields: [agree] },
      { signerEmail: 'cy@example.com', group: 'g1' },
    ]);
  });

  it('refuses a file it cannot use before anything is sent, and says what is wrong', async () => {
    const h = harness();
    const bad: [unknown, string][] = [
      ['{not json', '--fields: the file is not JSON'],
      [[company], "--fields: expected an object whose keys are signers' addresses, each with a list of fields"],
      [{ 'eve@example.com': [company] }, '--fields: eve@example.com is not one of the signers'],
      [{ '': [company] }, '--fields:  is not one of the signers'],
      [{ 'alex@example.com': [company], 'ALEX@example.com': [agree] }, '--fields: ALEX@example.com is given twice'],
      [{ 'alex@example.com': company }, '--fields: alex@example.com needs a list of fields'],
      [{ 'alex@example.com': [company, { ...company, type: 'dropdown' }] }, '--fields: alex@example.com, field 2 type must be "text" or "checkbox"'],
      [{ 'alex@example.com': [{ ...company, readOnly: true }] }, '--fields: alex@example.com, field 1 a read-only field needs a prefill value'],
      [{ 'alex@example.com': [{ ...company, ['bad\u001b[31m']: 1 }] }, '--fields: alex@example.com, field 1 has an unknown member "bad?[31m"'],
    ];
    for (const [value, message] of bad) {
      expect(await h.run('send', pdfPath, '--signer', 'alex@example.com', '--signer', 'did:bkey:sam', '--fields', fieldsFile(value)), message).toBe(1);
      expect(h.err.at(-1)).toBe(`Failed: ${message}`);
    }
    for (const empty of ['', '  ']) {
      expect(await h.run('send', pdfPath, '--signer', 'alex@example.com', '--fields', empty)).toBe(1);
      expect(h.err.at(-1)).toBe('Failed: --fields needs a file name; it was given empty');
    }
    expect(await h.run('send', pdfPath, '--signer', 'alex@example.com', '--fields', join(dir, 'none.json'))).toBe(1);
    expect(h.err.at(-1)).toMatch(/^Failed: No such file: /);
    expect(await h.run('send', pdfPath, '--signer', 'alex@example.com', '--fields', fieldsFile(' '.repeat(1024 * 1024 + 1)))).toBe(1);
    expect(h.err.at(-1)).toMatch(/is larger than 1048576 bytes and was not read$/);
    expect(h.api.sendForSignature).not.toHaveBeenCalled();
  });

  it('sends no fields member without --fields', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    await h.run('send', pdfPath, '--signer', 'alex@example.com');
    expect('fields' in h.api.sendForSignature.mock.calls[0][0].signers[0]).toBe(false);
  });
});

describe('bkey docsign send --group', () => {
  const BOARD = 'Board:2:Ada <ada@example.com>,ben@example.com,did:bkey:cy';

  it('declares the group and ties each member to it; steps are left to the SDK', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    expect(await h.run('send', pdfPath, '--signer', 'ceo@example.com', '--group', BOARD, '--sequential')).toBe(0);
    const [input] = h.api.sendForSignature.mock.calls[0];
    expect(input.groups).toEqual([{ key: 'g1', name: 'Board', threshold: 2 }]);
    expect(input.signingOrder).toBe('sequential');
    expect(input.signers).toEqual([
      { signerEmail: 'ceo@example.com' },
      { signerEmail: 'ada@example.com', signerName: 'Ada', group: 'g1' },
      { signerEmail: 'ben@example.com', group: 'g1' },
      { signerDid: 'did:bkey:cy', group: 'g1' },
    ]);
  });

  it('a request can be groups only, and sends no groups member without --group', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    expect(await h.run('send', pdfPath, '--group', 'A:1:a@example.com,b@example.com', '--group', 'B:2:c@example.com,d@example.com')).toBe(0);
    expect(h.api.sendForSignature.mock.calls[0][0].groups).toEqual([
      { key: 'g1', name: 'A', threshold: 1 },
      { key: 'g2', name: 'B', threshold: 2 },
    ]);
    await h.run('send', pdfPath, '--signer', 'a@example.com');
    expect('groups' in h.api.sendForSignature.mock.calls[1][0]).toBe(false);
  });

  it.each([
    ['Board:2', 'expected "<name>:<threshold>:<signer>'],
    [':2:a@example.com,b@example.com', 'expected "<name>:<threshold>:<signer>'],
    ['Board:two:a@example.com,b@example.com', 'expected "<name>:<threshold>:<signer>'],
    ['Board:0:a@example.com,b@example.com', 'expected "<name>:<threshold>:<signer>'],
    ['Board:1:a@example.com', 'a group has 2 to 20 members, got 1'],
    ['Board:3:a@example.com,b@example.com', 'from 1 to the number of members (2), got 3'],
    ['Board:1:a@example.com,nobody', 'Invalid --group member "nobody"'],
    [`Board:1:${Array.from({ length: 21 }, (_, i) => `m${i}@example.com`).join(',')}`, 'got 21'],
  ])('refuses --group %j before anything is sent', async (value, message) => {
    const h = harness();
    expect(await h.run('send', pdfPath, '--group', value)).toBe(1);
    expect(h.err.join('')).toContain(message);
    expect(h.api.sendForSignature).not.toHaveBeenCalled();
  });

  it('refuses a sixth group, two groups of one name, and a person listed twice', async () => {
    const h = harness();
    const group = (name: string, a: string, b: string) => ['--group', `${name}:1:${a}@example.com,${b}@example.com`];
    const six = ['a', 'b', 'c', 'd', 'e', 'f'].flatMap((n) => group(n, `${n}1`, `${n}2`));
    expect(await h.run('send', pdfPath, ...six)).toBe(1);
    expect(await h.run('send', pdfPath, ...group('Board', 'a', 'b'), ...group('board', 'c', 'd'))).toBe(1);
    expect(await h.run('send', pdfPath, ...group('A', 'a', 'b'), ...group('B', 'c', 'A'))).toBe(1);
    expect(await h.run('send', pdfPath, '--signer', 'a@example.com', ...group('A', 'a', 'b'))).toBe(1);
    expect(h.err).toEqual([
      expect.stringContaining('At most 5 --group'),
      expect.stringContaining('Two --group are named "board"'),
      expect.stringContaining('a@example.com is listed more than once'),
      expect.stringContaining('a@example.com is listed more than once'),
    ]);
    expect(h.api.sendForSignature).not.toHaveBeenCalled();
    expect(parseGroups([]).groups).toEqual([]);
  });

  it('refuses more than 20 signers in all before any upload, and takes exactly 20', async () => {
    const h = harness();
    h.api.sendForSignature.mockResolvedValue({ document: {}, envelope: envelope('active') });
    const group = (name: string, size: number) => [
      '--group',
      `${name}:1:${Array.from({ length: size }, (_, i) => `${name}${i}@example.com`).join(',')}`,
    ];
    expect(await h.run('send', pdfPath, ...group('a', 11), ...group('b', 11))).toBe(1);
    expect(h.err.join('')).toContain('at most 20 signers in all, group members included; got 22');
    expect(h.api.sendForSignature).not.toHaveBeenCalled();
    expect(await h.run('send', pdfPath, '--signer', 'ceo@example.com', ...group('a', 10), ...group('b', 9))).toBe(0);
    expect(h.api.sendForSignature.mock.calls[0][0].signers).toHaveLength(20);
  });

  it('a quoted name with a comma is one member; a quote never closed is refused, naming the member', async () => {
    expect(parseGroups(['Board:1:"Doe, Jane" <jane@example.com>,ben@example.com']).members).toEqual([
      { signerEmail: 'jane@example.com', signerName: 'Doe, Jane', group: 'g1' },
      { signerEmail: 'ben@example.com', group: 'g1' },
    ]);
    const h = harness();
    expect(await h.run('send', pdfPath, '--group', 'Board:1:ben@example.com,"Doe, Jane <jane@example.com>')).toBe(1);
    expect(h.err.join('')).toContain('Invalid --group "Board": the member "Doe, Jane <jane@example.com> has a double quote that is never closed');
    expect(h.api.sendForSignature).not.toHaveBeenCalled();
  });

  it('prints the server\'s refusal as it came when groups are not switched on', async () => {
    const h = harness();
    h.api.sendForSignature.mockRejectedValue(
      new DocSigningError('failed_precondition', 'doc-signing: signer groups are not available yet', {
        status: 400,
        reason: 'quorum_disabled',
      }),
    );
    expect(await h.run('send', pdfPath, '--group', BOARD, '--json')).toBe(1);
    expect(h.json().error).toEqual({
      code: 'failed_precondition',
      reason: 'quorum_disabled',
      status: 400,
      message: 'doc-signing: signer groups are not available yet',
    });
  });
});

describe('bkey docsign remind', () => {
  const answer = {
    envelopeId: ID,
    reminded: 1,
    signers: [
      { signerId: 's1', result: 'reminded' },
      { signerId: 's2', result: 'too_soon' },
      { signerId: 's3', result: 'later_result' },
    ],
  };

  it('reminds everyone waiting and says what happened for each signer, by name when the request can be read', async () => {
    const h = harness();
    h.api.remind.mockResolvedValue(answer);
    h.api.get.mockResolvedValue(envelope('active'));
    expect(await h.run('remind', ID)).toBe(0);
    expect(h.api.remind).toHaveBeenCalledWith(ID, { signerId: undefined });
    expect(h.out).toEqual([
      'Reminded 1 signer by email.',
      '  Alex <alex@example.com>: reminder sent',
      '  s2: not reminded: notified or reminded too recently',
      '  s3: later_result',
    ]);
  });

  it('--signer-id reminds one signer; nobody reminded is still exit 0; ids are printed when the request cannot be read', async () => {
    const h = harness();
    h.api.remind.mockResolvedValue({ envelopeId: ID, reminded: 0, signers: [{ signerId: 's1', result: 'not_waiting' }] });
    h.api.get.mockRejectedValue(new DocSigningError('network', 'down'));
    expect(await h.run('remind', ID, '--signer-id', 's1')).toBe(0);
    expect(h.api.remind).toHaveBeenCalledWith(ID, { signerId: 's1' });
    expect(h.out).toEqual([
      'No reminder was sent.',
      '  s1: not waiting to sign (signed, declined, not asked yet, or not a signer)',
    ]);
  });

  it('--json prints the answer as the API returned it and reads nothing else', async () => {
    const h = harness();
    h.api.remind.mockResolvedValue(answer);
    expect(await h.run('remind', ID, '--json')).toBe(0);
    expect(h.json()).toEqual(answer);
    expect(h.api.get).not.toHaveBeenCalled();
  });

  it('exits 1 with the server\'s refusal', async () => {
    const h = harness();
    h.api.remind.mockRejectedValue(
      new DocSigningError('failed_precondition', 'doc-signing: can only remind signers of an active envelope', {
        status: 412,
        reason: 'envelope_not_active',
      }),
    );
    expect(await h.run('remind', ID)).toBe(1);
    expect(h.err[0]).toContain('can only remind signers of an active envelope');
    expect(await h.run('remind', ID, '--json')).toBe(1);
    expect(h.json().error).toMatchObject({ code: 'failed_precondition', reason: 'envelope_not_active', status: 412 });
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
    expect(await h.run('list', '--limit', '101')).toBe(1);
    expect(h.api.list).not.toHaveBeenCalled();
    h.err.length = 0;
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
    h.fetchMock.mockResolvedValue(new Response(Buffer.from('%PDF-new')));
    expect(await h.run('download', ID, '-o', pdfPath)).toBe(1);
    expect(h.err[0]).toContain('already exists');
    expect(h.fetchMock).not.toHaveBeenCalled();
    expect(readFileSync(pdfPath).equals(PDF)).toBe(true);

    expect(await h.run('download', ID, '-o', pdfPath, '--force')).toBe(0);
    expect(readFileSync(pdfPath).toString()).toBe('%PDF-new');
  });

  it('without -o, writes a sanitised leaf name in the current directory, whatever the server says', async () => {
    const cwd = process.cwd();
    process.chdir(dir);
    try {
      for (const [serverName, expected] of [
        ['../../escape.pdf', 'escape.pdf'],
        ['.bashrc', 'bashrc.pdf'],
        ['..\\evil\\x', 'x.pdf'],
        ['', `${ID}.pdf`],
      ]) {
        const h = harness();
        h.api.downloadUrl.mockResolvedValue({ url: 'https://files.example/x', filename: serverName, pageCount: 1 });
        h.fetchMock.mockResolvedValue(new Response(PDF));
        expect(await h.run('download', ID, '--json')).toBe(0);
        // realpath: macOS tmp dirs are symlinked.
        expect(h.json().path.endsWith(`${dir.split('/').pop()}/${expected}`)).toBe(true);
        expect(existsSync(join(dir, expected))).toBe(true);
      }
      expect(existsSync(join(dir, '.bashrc'))).toBe(false);
      expect(existsSync(join(dir, '..', '..', 'escape.pdf'))).toBe(false);
    } finally {
      process.chdir(cwd);
    }
  });

  it('without -o, an existing file of the server-chosen name is not overwritten', async () => {
    const cwd = process.cwd();
    process.chdir(dir);
    try {
      const h = harness();
      h.api.downloadUrl.mockResolvedValue({ url: 'https://files.example/x', filename: 'x/nda.pdf', pageCount: 1 });
      h.fetchMock.mockResolvedValue(new Response(Buffer.from('%PDF-new')));
      expect(await h.run('download', ID)).toBe(1);
      expect(h.err[0]).toContain('already exists');
      expect(readFileSync(pdfPath).equals(PDF)).toBe(true);
    } finally {
      process.chdir(cwd);
    }
  });

  it('refuses to write bytes with no %PDF- in the first kilobyte', async () => {
    const late = `<html>${' '.repeat(1024)}%PDF-</html>`;
    for (const body of ['#!/bin/sh\nrm -rf ~', '<Error>AccessDenied</Error>', late, '']) {
      const h = harness();
      h.api.downloadUrl.mockResolvedValue({ url: 'https://files.example/x', filename: 'nda.pdf', pageCount: 1 });
      h.fetchMock.mockResolvedValue(new Response(body));
      const target = join(dir, 'out.pdf');
      expect(await h.run('download', ID, '-o', target)).toBe(1);
      expect(h.err[0]).toContain('not a PDF');
      expect(existsSync(target)).toBe(false);
    }
  });

  it('writes a PDF with a short preamble before %PDF-, as send accepts', async () => {
    const h = harness();
    h.api.downloadUrl.mockResolvedValue({ url: 'https://files.example/x', filename: 'nda.pdf', pageCount: 1 });
    const withPreamble = Buffer.concat([Buffer.from('\uFEFF\r\n@PJL ENTER LANGUAGE=PDF\r\n'), PDF]);
    h.fetchMock.mockResolvedValue(new Response(withPreamble));
    const target = join(dir, 'out.pdf');
    expect(await h.run('download', ID, '-o', target)).toBe(0);
    expect(readFileSync(target).equals(withPreamble)).toBe(true);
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

describe('bkey docsign certificate', () => {
  const CERT = Buffer.from('%PDF-1.7\ncertificate');
  const answer = { bytes: new Uint8Array(CERT), filename: `certificate-of-completion-${ID}.pdf`, contentType: 'application/pdf' };

  it('writes the PDF where -o says and prints where; --json prints what was written, not the bytes', async () => {
    const h = harness();
    h.api.getCertificate.mockResolvedValue(answer);
    const target = join(dir, 'cert.pdf');
    expect(await h.run('certificate', ID, '-o', target)).toBe(0);
    expect(h.api.getCertificate).toHaveBeenCalledWith(ID);
    expect(readFileSync(target).equals(CERT)).toBe(true);
    expect(h.out).toEqual([
      `Wrote ${target} (${CERT.length} bytes, sha256 ${sha256Hex(CERT)})`,
      'This is the Certificate of Completion: how the document was signed. It is not the signed document.',
    ]);
    // Nothing is left beside it.
    expect(readdirSync(dir).filter((name) => name.endsWith('.tmp'))).toEqual([]);

    const other = join(dir, 'cert2.pdf');
    h.out.length = 0;
    expect(await h.run('certificate', ID, '--output', other, '--json')).toBe(0);
    expect(h.json()).toEqual({ id: ID, path: other, bytes: CERT.length, sha256: sha256Hex(CERT), contentType: 'application/pdf' });
  });

  it('refuses to overwrite without --force, before asking the server; and also a file that appeared meanwhile', async () => {
    const h = harness();
    h.api.getCertificate.mockResolvedValue(answer);
    expect(await h.run('certificate', ID, '-o', pdfPath)).toBe(1);
    expect(h.err[0]).toBe(`Failed: ${pdfPath} already exists (use --force to overwrite)`);
    expect(h.api.getCertificate).not.toHaveBeenCalled();
    expect(readFileSync(pdfPath).equals(PDF)).toBe(true);

    const late = join(dir, 'late.pdf');
    h.api.getCertificate.mockImplementation(async () => {
      writeFileSync(late, 'someone else wrote this');
      return answer;
    });
    expect(await h.run('certificate', ID, '-o', late)).toBe(1);
    expect(h.err.at(-1)).toBe(`Failed: ${late} already exists (use --force to overwrite)`);
    expect(readFileSync(late, 'utf8')).toBe('someone else wrote this');
    expect(readdirSync(dir).filter((name) => name.endsWith('.tmp'))).toEqual([]);

    h.api.getCertificate.mockResolvedValue(answer);
    expect(await h.run('certificate', ID, '-o', pdfPath, '--force')).toBe(0);
    expect(readFileSync(pdfPath).equals(CERT)).toBe(true);
  });

  it('without -o, writes a plain name in the current directory, whatever the server says', async () => {
    const cwd = process.cwd();
    process.chdir(dir);
    try {
      for (const [serverName, expected] of [
        [answer.filename, `certificate-of-completion-${ID}.pdf`],
        ['../../escape.pdf', 'escape.pdf'],
        ['', `${ID}.pdf`],
      ]) {
        const h = harness();
        h.api.getCertificate.mockResolvedValue({ ...answer, filename: serverName });
        expect(await h.run('certificate', ID, '--json')).toBe(0);
        expect(h.json().path).toBe(join(process.cwd(), expected!));
        expect(existsSync(join(process.cwd(), expected!))).toBe(true);
      }
    } finally {
      process.chdir(cwd);
    }
  });

  it('saves under the longest file name the disk allows', async () => {
    const h = harness();
    h.api.getCertificate.mockResolvedValue(answer);
    const target = join(dir, `${'a'.repeat(246)}.pdf`);
    expect(await h.run('certificate', ID, '-o', target)).toBe(0);
    expect(h.err).toEqual([]);
    expect(readFileSync(target).equals(CERT)).toBe(true);
    expect(readdirSync(dir).filter((name) => name.endsWith('.tmp'))).toEqual([]);
  });

  it("reports the server's refusal and writes nothing", async () => {
    const h = harness();
    const target = join(dir, 'none.pdf');
    h.api.getCertificate.mockRejectedValue(
      new DocSigningError('failed_precondition', 'doc-signing: envelope is not completed', { status: 412, reason: 'not_completed' }),
    );
    expect(await h.run('certificate', ID, '-o', target)).toBe(1);
    expect(h.err).toEqual(['Failed: doc-signing: envelope is not completed']);
    expect(await h.run('certificate', ID, '-o', target, '--json')).toBe(1);
    expect(h.json().error).toEqual({ code: 'failed_precondition', reason: 'not_completed', status: 412, message: 'doc-signing: envelope is not completed' });
    expect(existsSync(target)).toBe(false);
  });
});

describe('writeFileAtomic', () => {
  const code = (name: string) => Object.assign(new Error(name), { code: name });
  const temps = () => readdirSync(dir).filter((name) => name.endsWith('.tmp'));
  const bytes = new Uint8Array(Buffer.from('%PDF-new'));

  it('where the disk has no hard links, makes the target itself, and still never replaces a file', () => {
    for (const refusal of ['EPERM', 'ENOTSUP', 'EXDEV']) {
      const target = join(dir, `${refusal}.pdf`);
      const link = vi.fn(() => {
        throw code(refusal);
      });
      writeFileAtomic(target, bytes, false, { write: writeFileSync, link });
      expect(link).toHaveBeenCalledTimes(1);
      expect(readFileSync(target, 'utf8')).toBe('%PDF-new');
      // The name is taken now: the same call fails with EEXIST and the file stays.
      writeFileSync(target, 'kept');
      expect(() => writeFileAtomic(target, bytes, false, { write: writeFileSync, link })).toThrow(expect.objectContaining({ code: 'EEXIST' }));
      expect(readFileSync(target, 'utf8')).toBe('kept');
    }
    expect(temps()).toEqual([]);
  });

  it('leaves nothing behind when a write fails partway: not the temporary file, not half a target', () => {
    const partial = (failAt: (path: string) => boolean) => (path: string, data: Uint8Array, options: { flag: 'wx' }) => {
      if (!failAt(path)) return writeFileSync(path, data, options);
      writeFileSync(path, data.subarray(0, 3), options);
      throw code('ENOSPC');
    };
    const target = join(dir, 'partial.pdf');
    // The temporary write fails.
    expect(() => writeFileAtomic(target, bytes, false, { write: partial((path) => path.endsWith('.tmp')), link: () => undefined })).toThrow(expect.objectContaining({ code: 'ENOSPC' }));
    expect([temps(), existsSync(target)]).toEqual([[], false]);
    // No hard links, and then the write of the target itself fails.
    const noLink = () => {
      throw code('EPERM');
    };
    expect(() => writeFileAtomic(target, bytes, false, { write: partial((path) => path === target), link: noLink })).toThrow(expect.objectContaining({ code: 'ENOSPC' }));
    expect([temps(), existsSync(target)]).toEqual([[], false]);
  });

  it('with force replaces the file; the temporary name is short and beside the target', () => {
    const seen: string[] = [];
    const write = (path: string, data: Uint8Array, options: { flag: 'wx' }) => {
      seen.push(path);
      writeFileSync(path, data, options);
    };
    writeFileAtomic(pdfPath, bytes, true, { write, link: () => undefined });
    expect(readFileSync(pdfPath, 'utf8')).toBe('%PDF-new');
    expect(seen).toHaveLength(1);
    expect(seen[0]!.slice(0, dir.length + 1)).toBe(`${dir}/`);
    expect(seen[0]!.slice(dir.length + 1)).toMatch(/^\.bkey-[0-9a-f]{8}\.tmp$/);
    expect(temps()).toEqual([]);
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

  describe('--offline: the signed PDF alone, with no request', () => {
    const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    const base58 = (bytes: Uint8Array): string => {
      let n = 0n;
      for (const b of bytes) n = n * 256n + BigInt(b);
      let text = '';
      for (; n > 0n; n /= 58n) text = B58[Number(n % 58n)] + text;
      return text;
    };

    /** A PDF with `proof` attached as bkey-sign-proof.json, written by hand. */
    const pdfWith = (proof: unknown): Buffer => {
      const data = Buffer.from(JSON.stringify(proof));
      const objects = [
        '<< /Type /Catalog /Names << /EmbeddedFiles << /Names [(bkey-sign-proof.json) 2 0 R] >> >> >>',
        '<< /Type /Filespec /F (bkey-sign-proof.json) /EF << /F 3 0 R >> >>',
        `<< /Type /EmbeddedFile /Length ${data.length} >>\nstream\n${data.toString('latin1')}\nendstream`,
      ];
      let out = '%PDF-1.7\n';
      const offsets = objects.map((body, i) => {
        const at = out.length;
        out += `${i + 1} 0 obj\n${body}\nendobj\n`;
        return at;
      });
      const rows = offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('');
      out += `xref\n0 4\n0000000000 65535 f \n${rows}trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n${out.length}\n%%EOF\n`;
      return Buffer.from(out, 'latin1');
    };

    /** A proof one signer really signed for PDF, built the way the server builds it. */
    const signedProof = (change: (message: string) => string = (m) => m) => {
      const { privateKey, publicKey } = generateKeyPairSync('ed25519');
      const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x!, 'base64url');
      const publicKeyMultibase = `z${base58(Uint8Array.from([0xed, 0x01, ...raw]))}`;
      const did = `did:bkey:${publicKeyMultibase}`;
      const payload = { signingRequestBundleId: ID, documentHash: sha256Hex(PDF), filename: 'nda.pdf' };
      const signedMessage = [
        'Owner requests your signature:',
        did,
        '',
        'Sign document: NDA',
        '',
        'Transaction: doc_signing',
        'Requester: Owner',
        `Challenge: ${'c'.repeat(64)}`,
        `Payload Hash: ${canonicalSha256Hex(payload)}`,
        'Issued At: 2026-12-01T00:00:00.000Z',
        'Expiration Time: 2026-12-31T00:00:00.000Z',
      ].join('\n');
      return {
        type: 'BKeySignProof',
        version: 2,
        documentHash: sha256Hex(PDF),
        signingRequestBundleId: ID,
        created: '2026-12-02T00:00:00.000Z',
        verificationUrl: `https://bkey.id/verify/doc/${ID}`,
        signers: [
          {
            assurance: 'device_key',
            signerId: 's1',
            signerDid: did,
            verificationMethod: `${did}#key-0`,
            signatureType: 'Ed25519Signature2020',
            signatureValue: sign(null, Buffer.from(signedMessage), privateKey).toString('base64'),
            signedMessage: change(signedMessage),
            payload,
            publicKeyMultibase,
            signedAt: '2026-12-02T00:00:00.000Z',
          },
        ],
        signatures: [],
      };
    };

    const write = (name: string, bytes: Buffer): string => {
      const path = join(dir, name);
      writeFileSync(path, bytes);
      return path;
    };
    /** Nothing may be asked of BKey, with or without credentials. */
    const expectNoRequest = (h: ReturnType<typeof harness>): void => {
      expect(h.publicApi).not.toHaveBeenCalled();
      expect(h.apiOpts).toEqual([]);
      expect(h.fetchMock).not.toHaveBeenCalled();
      expect(h.api.verify).not.toHaveBeenCalled();
    };

    it('exits 0 and names each signer when the signatures and the original check', async () => {
      const h = harness();
      const signed = write('nda-signed.pdf', pdfWith(signedProof()));
      expect(await h.run('verify', '--file', signed, '--offline', '--original', pdfPath)).toBe(0);
      expect(h.out[0]).toBe('nda-signed.pdf: VALID for these keys');
      expect(h.out[1]).toMatch(/^ {2}Not confirmed: that BKey issued this file, or who holds each key\..* or pass --signer\.$/);
      expect(h.out.join('\n')).toMatch(/ {2}1\. did:bkey:z6Mk\w+: valid/);
      expect(h.out.join('\n')).toContain('Not checked:');
      expect(h.err).toEqual([]);
      expectNoRequest(h);
    });

    it('holds the signers to --signer: 0 for the DID named, 1 when the DID named is not in the file', async () => {
      const signed = write('nda-signed.pdf', pdfWith(signedProof()));
      const first = harness();
      await first.run('verify', '--file', signed, '--offline', '--original', pdfPath);
      const did = /(did:bkey:z6Mk\w+): valid/.exec(first.out.join('\n'))![1]!;
      const named = harness();
      expect(await named.run('verify', '--file', signed, '--offline', '--original', pdfPath, '--signer', did)).toBe(0);
      expect(named.out[0]).toBe('nda-signed.pdf: VALID, signed by the DIDs you named');
      const other = harness();
      expect(await other.run('verify', '--file', signed, '--offline', '--original', pdfPath, '--signer', did, '--signer', 'did:bkey:z6MkSomeoneElse')).toBe(1);
      expect(other.out[0]).toBe('nda-signed.pdf: INVALID (expected_signer_missing)');
      expectNoRequest(other);
    });

    it('exits 2, not 0, without the original: the file alone does not show what was signed', async () => {
      const h = harness();
      const signed = write('nda-signed.pdf', pdfWith(signedProof()));
      expect(await h.run('verify', '--file', signed, '--offline')).toBe(2);
      expect(h.out[0]).toBe('nda-signed.pdf: UNVERIFIABLE (original_not_supplied)');
      expect(h.out.join('\n')).toMatch(/ {2}1\. did:bkey:z6Mk\w+: valid/);
      expectNoRequest(h);
    });

    it('exits 1 for a changed proof, another document, or a file that is not a signed PDF', async () => {
      const forged = write('forged.pdf', pdfWith(signedProof((m) => m.replace('NDA', 'Loan'))));
      const h = harness();
      expect(await h.run('verify', '--file', forged, '--offline', '--original', pdfPath)).toBe(1);
      expect(h.out[0]).toBe('forged.pdf: INVALID (bad_signature)');

      const signed = write('nda-signed.pdf', pdfWith(signedProof()));
      const other = harness();
      expect(
        await other.run('verify', '--file', signed, '--offline', '--original', write('other.pdf', Buffer.from('%PDF-1.7 other'))),
      ).toBe(1);
      expect(other.out[0]).toBe('nda-signed.pdf: INVALID (document_hash_mismatch)');

      const plain = harness();
      expect(await plain.run('verify', '--file', pdfPath, '--offline')).toBe(1);
      // The fixture is a header with nothing after it.
      expect(plain.out[0]).toBe('nda.pdf: INVALID (pdf_malformed)');
      for (const each of [h, other, plain]) expectNoRequest(each);
    });

    it('--json prints one object with the per-signer results', async () => {
      const h = harness();
      const signed = write('nda-signed.pdf', pdfWith(signedProof()));
      expect(await h.run('verify', '--file', signed, '--offline', '--original', pdfPath, '--json')).toBe(0);
      expect(h.json()).toMatchObject({
        ok: true,
        offline: true,
        status: 'valid',
        file: { path: signed },
        original: { sha256: sha256Hex(PDF) },
        proof: { envelopeId: ID, documentHash: sha256Hex(PDF) },
        document: { status: 'valid' },
        signers: [{ status: 'valid', keyBinding: 'self_certifying' }],
      });
      expect(h.json().notChecked.length).toBeGreaterThan(0);

      const j = harness();
      expect(await j.run('verify', '--file', signed, '--offline', '--json')).toBe(2);
      expect(j.json()).toMatchObject({ ok: false, status: 'unverifiable', reason: 'original_not_supplied' });
      expect(j.out).toHaveLength(1);
    });

    it('an id given with the file must be the one the proof is for', async () => {
      const signed = write('nda-signed.pdf', pdfWith(signedProof()));
      const same = harness();
      expect(await same.run('verify', ID, '--file', signed, '--offline', '--original', pdfPath)).toBe(0);

      const otherId = '11111111-1111-4111-8111-111111111111';
      const h = harness();
      expect(await h.run('verify', otherId, '--file', signed, '--offline', '--original', pdfPath)).toBe(1);
      // The first line is the answer: never VALID beside a non-zero exit.
      expect(h.out[0]).toBe('nda-signed.pdf: INVALID (envelope_mismatch)');
      expect(h.out[1]).toContain(`is for envelope ${ID}`);

      const j = harness();
      expect(await j.run('verify', otherId, '--file', signed, '--offline', '--original', pdfPath, '--json')).toBe(1);
      expect(j.json()).toMatchObject({ ok: false, status: 'invalid', reason: 'envelope_mismatch', signers: [{ status: 'valid' }] });
      expectNoRequest(h);
    });

    it('--json: every answer that is not exit 0 says why in reason', async () => {
      const signed = write('nda-signed.pdf', pdfWith(signedProof()));
      const cases: [string[], number][] = [
        [['--file', signed, '--offline'], 2],
        [['--file', signed, '--offline', '--original', write('other.pdf', Buffer.from('%PDF-1.7 other'))], 1],
        [['--file', pdfPath, '--offline'], 1],
        [['11111111-1111-4111-8111-111111111111', '--file', signed, '--offline', '--original', pdfPath], 1],
        [['--file', write('forged.pdf', pdfWith(signedProof((m) => m.replace('NDA', 'Loan')))), '--offline', '--original', pdfPath], 1],
      ];
      for (const [args, code] of cases) {
        const h = harness();
        expect(await h.run('verify', ...args, '--json'), args.join(' ')).toBe(code);
        expect(h.json().ok).toBe(false);
        expect(h.json().status).not.toBe('valid');
        expect(typeof h.json().reason, args.join(' ')).toBe('string');
      }
    });

    it('prints nothing from the file that acts on a terminal, in text or in JSON', async () => {
      const proof = signedProof();
      const hostile = { ...proof, signers: [{ ...proof.signers[0]!, signerDid: `${proof.signers[0]!.signerDid}\u200f\u202e\u001b[2J` }] };
      const signed = write('nda-signed.pdf', pdfWith(hostile));
      for (const flags of [[], ['--json']]) {
        const h = harness();
        expect(await h.run('verify', '--file', signed, '--offline', '--original', pdfPath, ...flags)).toBe(1);
        expect(h.out.join('\n')).not.toMatch(/[\u0000-\u0009\u000b-\u001f\p{Cf}]/u);
      }
    });

    it('reads a file through one handle and never past the limit', async () => {
      const h = harness();
      const big = join(dir, 'big.pdf');
      writeFileSync(big, Buffer.alloc(64 * 1024 * 1024 + 1));
      expect(await h.run('verify', '--file', big, '--offline')).toBe(1);
      expect(h.err.at(-1)).toContain('was not read');
      rmSync(big);
      expect(await h.run('verify', '--file', dir, '--offline')).toBe(1);
      expect(h.err.at(-1)).toContain('No such file');
    });

    it('bad usage exits 1 before anything is read or asked', async () => {
      const h = harness();
      expect(await h.run('verify', '--offline')).toBe(1);
      expect(h.err.at(-1)).toContain('--offline needs --file');
      expect(await h.run('verify', '--file', join(dir, 'nope.pdf'), '--offline')).toBe(1);
      expect(await h.run('verify', '--file', pdfPath, '--offline', '--original', dir)).toBe(1);
      expect(await h.run('verify', ID, '--original', pdfPath)).toBe(1);
      expect(h.err.at(-1)).toContain('--original is only used with --offline');
      // Said first, whatever else is wrong: here there is no id and no file either.
      expect(await h.run('verify', '--signer', 'did:bkey:z6MkSomeone')).toBe(1);
      expect(h.err.at(-1)).toContain('--signer is only used with --offline');
      expect(await h.run('verify', '--original', pdfPath)).toBe(1);
      expect(h.err.at(-1)).toContain('--original is only used with --offline');
      for (const bad of ['Anna', 'did:bkey:', 'did:bkey:z6 Mk']) {
        expect(await h.run('verify', '--offline', '--signer', bad), bad).toBe(1);
        expect(h.err.at(-1)).toContain('--signer takes a DID');
      }
      expect(await h.run('verify')).toBe(1);
      expect(await h.run('verify', '--file', pdfPath)).toBe(1);
      expect(h.err.at(-1)).toContain('--offline');
      expectNoRequest(h);
    });
  });

  it('a file path in place of the id explains that lookup by hash is not available', async () => {
    const h = harness();
    expect(await h.run('verify', pdfPath)).toBe(1);
    expect(h.err[0]).toContain('cannot look a document up by its hash');
    expect(h.api.verify).not.toHaveBeenCalled();
  });

  describe('a 404 from the verify route, through the real SDK client', () => {
    afterEach(() => vi.unstubAllGlobals());

    // The hint must not depend on the wording of the server's message.
    it.each([
      ['the message the backend sends today', { success: false, error: { code: 'not_found', message: 'doc-signing: completed document not found' } }],
      ['a generic not_found', { success: false, error: { code: 'not_found', message: 'not found' } }],
      ['a body that is not the API envelope', { statusCode: 404, error: 'Not Found' }],
    ])('%s', async (_name, body) => {
      const fetchStub = vi.fn().mockImplementation(
        async () => new Response(JSON.stringify(body), { status: 404 }),
      );
      vi.stubGlobal('fetch', fetchStub);
      for (const args of [[], ['--json']]) {
        const h = harness();
        h.publicApi.mockImplementation(
          () => new BKey({ apiUrl: 'https://api.example' }).docSigning as never,
        );
        expect(await h.run('verify', ID, ...args)).toBe(1);
        const said = args.length ? h.json().error.message : h.err[0];
        expect(said).toContain('the id is unknown, or signing is not finished');
        if (args.length) expect(h.json().error).toMatchObject({ code: 'not_found', status: 404 });
      }
      expect(fetchStub.mock.calls[0][0]).toBe(`https://api.example/v1/doc-signing/verify/${ID}`);
    });

    it('another failure of the route is reported as itself, without that hint', async () => {
      vi.stubGlobal('fetch', vi.fn().mockImplementation(async () => new Response('{}', { status: 503 })));
      const h = harness();
      h.publicApi.mockImplementation(
        () => new BKey({ apiUrl: 'https://api.example' }).docSigning as never,
      );
      expect(await h.run('verify', ID)).toBe(1);
      expect(h.err[0]).not.toContain('signing is not finished');
    });
  });

  it('an id that is neither a UUID nor a file, and a missing --file, exit 1 cleanly', async () => {
    const h = harness();
    expect(await h.run('verify', 'not-an-id')).toBe(1);
    expect(await h.run('verify', ID, '--file', join(dir, 'nope.pdf'))).toBe(1);
    expect(await h.run('verify', ID, '--file', dir)).toBe(1);
    expect(h.err).toHaveLength(3);
    expect(h.err[0]).toContain('is not a request id');
    expect(h.err[1]).toContain('No such file');
    expect(h.api.verify).not.toHaveBeenCalled();
  });
});
