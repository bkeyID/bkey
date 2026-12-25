// copyright © 2025-2026 bkey inc. all rights reserved.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Command } from 'commander';
import { BKey, DocSigningError, MAX_DEFAULT_PLACEMENTS, defaultPlacement } from '@bkey/sdk';
import type { Envelope, Template } from '@bkey/sdk';
import { buildDocsignCommand, type DocsignDeps } from './docsign.js';
import { formatTemplate, parseRoleSigner, parseTemplateRole } from '../lib/docsign.js';

const ID = '7a1b2c3d-1d0a-4a52-9a53-0d6f3f0c8f5e';
const ENVELOPE = '3f0c8f5e-1d0a-4a52-9a53-0d6f7a1b2c3d';
const DOC = '0d6f7a1b-1d0a-4a52-9a53-3f0c8f5e2c3d';
const PDF = Buffer.from('%PDF-1.7\n%test\n');

class Exit extends Error {
  constructor(readonly code: number) {
    super(`exit ${code}`);
  }
}

const template = (extra: Partial<Template> = {}): Template => ({
  id: ID,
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
  roles: [
    { id: 'r1', key: 'tenant', name: 'Tenant', role: 'signer', stepOrder: 1 },
    { id: 'r2', key: 'agent', name: 'Letting agent', role: 'cc', stepOrder: 1 },
  ],
  fields: [
    { id: 'f1', roleKey: 'tenant', pageNumber: 1, x: 0.1, y: 0.8, width: 0.3, height: 0.07, type: 'signature', required: true, label: null, options: null },
    { id: 'f2', roleKey: 'tenant', pageNumber: 1, x: 0.5, y: 0.8, width: 0.3, height: 0.07, type: 'date', required: true, label: null, options: null },
  ],
  ...extra,
});

const envelope = (status: string): Envelope =>
  ({
    id: ENVELOPE,
    title: 'Lease',
    status,
    expiresAt: '2026-12-31T00:00:00.000Z',
    completedAt: null,
    voidedAt: null,
    voidReason: null,
    signers: [{ id: 's1', signerEmail: 'ada@example.com', signerDid: null, signerName: 'Ada', role: 'signer', status: status === 'draft' ? 'pending' : 'notified', signedAt: null, rejectedAt: null }],
  }) as unknown as Envelope;

function harness() {
  const api = {
    uploadDocument: vi.fn(),
    createTemplate: vi.fn(),
    listTemplates: vi.fn(),
    getTemplate: vi.fn(),
    useTemplate: vi.fn(),
    deleteTemplate: vi.fn(),
  };
  const out: string[] = [];
  const err: string[] = [];
  const apiOpts: unknown[] = [];
  const deps = {
    api: (opts: unknown) => {
      apiOpts.push(opts);
      return api;
    },
    publicApi: () => api,
    fetch: vi.fn(),
    out: (line: string) => out.push(line),
    err: (line: string) => err.push(line),
    exit: (code: number): never => {
      throw new Exit(code);
    },
  } as unknown as DocsignDeps;

  const quiet = (command: Command) => {
    command.exitOverride();
    command.configureOutput({ writeErr: (s) => err.push(s), writeOut: (s) => out.push(s) });
    command.commands.forEach(quiet);
  };
  /** Run `bkey docsign templates …`; resolves with the exit code (0 when it returned). */
  const run = async (...argv: string[]): Promise<number> => {
    const command = buildDocsignCommand(deps);
    quiet(command);
    out.length = 0;
    err.length = 0;
    try {
      await command.parseAsync(['templates', ...argv], { from: 'user' });
      return 0;
    } catch (e) {
      if (e instanceof Exit) return e.code;
      const code = (e as { exitCode?: number }).exitCode;
      if (typeof code === 'number') return code;
      throw e;
    }
  };
  const json = (): any => JSON.parse(out.join('\n'));
  return { api, out, err, apiOpts, run, json };
}

let dir: string;
let pdf: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'bkey-docsign-templates-'));
  pdf = join(dir, 'lease.pdf');
  writeFileSync(pdf, PDF);
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('parseTemplateRole and parseRoleSigner', () => {
  it('reads a role key, with or without a name', () => {
    expect(parseTemplateRole('tenant')).toEqual({ key: 'tenant', name: 'tenant' });
    expect(parseTemplateRole('signer_1= The Tenant ')).toEqual({ key: 'signer_1', name: 'The Tenant' });
    for (const bad of ['', 'Tenant', 'a b', '-x', '=Tenant', 'tenant=', `${'a'.repeat(65)}`]) {
      expect(() => parseTemplateRole(bad), bad).toThrow(/Invalid --role/);
    }
  });

  it('reads who fills a role, written as for send --signer', () => {
    expect(parseRoleSigner('tenant=ada@example.com')).toEqual({ roleKey: 'tenant', signerEmail: 'ada@example.com' });
    expect(parseRoleSigner('tenant=did:bkey:z6Mk')).toEqual({ roleKey: 'tenant', signerDid: 'did:bkey:z6Mk' });
    expect(parseRoleSigner('tenant="Ada L" <ada@example.com>')).toEqual({ roleKey: 'tenant', signerEmail: 'ada@example.com', name: 'Ada L' });
    for (const bad of ['ada@example.com', 'tenant', 'tenant=', 'tenant=not-an-address', 'Tenant=ada@example.com']) {
      expect(() => parseRoleSigner(bad), bad).toThrow(/Invalid --signer/);
    }
  });
});

describe('bkey docsign templates list / get', () => {
  it('lists templates as rows, passes --status and --limit, and says when there are none', async () => {
    const h = harness();
    h.api.listTemplates.mockResolvedValue({ items: [template(), template({ id: 'other', name: 'NDA\u001b[31m', status: 'archived' })], nextCursor: null });
    expect(await h.run('list', '--status', 'active', '--limit', '5', '--agent')).toBe(0);
    expect(h.api.listTemplates).toHaveBeenCalledWith({ status: 'active', limit: 5 });
    expect(h.apiOpts[0]).toEqual({ agent: true, human: undefined, profile: undefined });
    expect(h.out).toEqual([
      `${ID}  active    2026-12-01T00:00:00.000Z  Lease`,
      // A name is whatever its owner typed: an escape in it is not sent to the terminal.
      'other  archived  2026-12-01T00:00:00.000Z  NDA?[31m',
    ]);
    h.api.listTemplates.mockResolvedValue({ items: [], nextCursor: null });
    expect(await h.run('list')).toBe(0);
    expect(h.out).toEqual(['No templates found.']);
  });

  it('list --json prints the page; a bad --status or --limit is refused before any call', async () => {
    const h = harness();
    const page = { items: [template()], nextCursor: null };
    h.api.listTemplates.mockResolvedValue(page);
    expect(await h.run('list', '--json')).toBe(0);
    expect(h.json()).toEqual(page);
    h.api.listTemplates.mockClear();
    expect(await h.run('list', '--status', 'draft')).toBe(1);
    expect(h.err[0]).toBe('Failed: --status must be one of: active, archived');
    expect(await h.run('list', '--limit', '101')).not.toBe(0);
    expect(h.api.listTemplates).not.toHaveBeenCalled();
  });

  it('get shows the roles with their keys and how many fields each has', async () => {
    const h = harness();
    h.api.getTemplate.mockResolvedValue(template({ signingOrder: 'sequential', description: 'For flats', defaultMessage: 'Please sign' }));
    expect(await h.run('get', ID)).toBe(0);
    expect(h.api.getTemplate).toHaveBeenCalledWith(ID);
    expect(h.out).toEqual([
      `Template ${ID}`,
      '  Name:     Lease',
      '  Status:   active',
      `  Document: ${DOC}`,
      '  Order:    sequential',
      '  Description: For flats',
      '  Expires:  14 days after it is sent',
      '  Message:  Please sign',
      '  Roles:',
      '    tenant  Tenant  step 1  2 fields',
      '    agent  Letting agent [cc]  step 1  0 fields',
    ]);
    expect(await h.run('get', ID, '--json')).toBe(0);
    expect(h.json().roles).toHaveLength(2);
    expect(formatTemplate(template({ defaultExpiryDays: null }))).toEqual([
      `Template ${ID}`,
      '  Name:     Lease',
      '  Status:   active',
      `  Document: ${DOC}`,
      '  Order:    parallel',
      '  Roles:',
      '    tenant  Tenant  2 fields',
      '    agent  Letting agent [cc]  0 fields',
    ]);
  });

  it('get reports a template that is not there, as text and as JSON', async () => {
    const h = harness();
    h.api.getTemplate.mockRejectedValue(new DocSigningError('not_found', 'doc-signing: template not found', { status: 404, reason: 'template_not_found' }));
    expect(await h.run('get', ID)).toBe(1);
    expect(h.err).toEqual(['Failed: doc-signing: template not found']);
    expect(await h.run('get', ID, '--json')).toBe(1);
    expect(h.json()).toEqual({ error: { code: 'not_found', reason: 'template_not_found', status: 404, message: 'doc-signing: template not found' } });
  });
});

describe('bkey docsign templates create', () => {
  it('uploads the PDF, then saves a template with one default signature box for each role', async () => {
    const h = harness();
    h.api.uploadDocument.mockResolvedValue({ id: DOC, pageCount: 3 });
    h.api.createTemplate.mockResolvedValue(template());
    expect(await h.run('create', pdf, '--name', 'Lease', '--role', 'tenant=Tenant', '--role', 'landlord', '--expires-in-days', '14', '--message', 'Please sign', '--description', 'For flats', '--idempotency-key', 'k1')).toBe(0);
    expect(h.api.uploadDocument).toHaveBeenCalledWith({ file: PDF, filename: 'lease.pdf' }, { idempotencyKey: 'k1:tpl-doc' });
    expect(h.api.createTemplate).toHaveBeenCalledWith(
      {
        documentId: DOC,
        name: 'Lease',
        description: 'For flats',
        signingOrder: undefined,
        defaultExpiryDays: 14,
        defaultMessage: 'Please sign',
        roles: [{ key: 'tenant', name: 'Tenant' }, { key: 'landlord', name: 'landlord' }],
        fields: [
          { roleKey: 'tenant', ...defaultPlacement(0, 3) },
          { roleKey: 'landlord', ...defaultPlacement(1, 3) },
        ],
      },
      { idempotencyKey: 'k1:tpl-new' },
    );
    expect(h.out[0]).toBe(`Template created: ${ID}`);
    expect(h.out).toContain('    tenant  Tenant  2 fields');
    expect(h.out.at(-1)).toBe(`Use it with: bkey docsign templates use ${ID} --signer <role>=<email-or-did>`);
  });

  it('--sequential numbers the roles in the order given; --json prints the template and the document', async () => {
    const h = harness();
    h.api.uploadDocument.mockResolvedValue({ id: DOC, pageCount: 1 });
    h.api.createTemplate.mockResolvedValue(template());
    expect(await h.run('create', pdf, '--name', 'Lease', '--role', 'b', '--role', 'a', '--sequential', '--json')).toBe(0);
    const [input, write] = h.api.createTemplate.mock.calls[0]!;
    expect(input.signingOrder).toBe('sequential');
    expect(input.roles).toEqual([{ key: 'b', name: 'b', stepOrder: 1 }, { key: 'a', name: 'a', stepOrder: 2 }]);
    expect(write).toEqual({ idempotencyKey: undefined });
    expect(h.json()).toEqual({ template_id: ID, template: template(), document: { id: DOC, pageCount: 1 } });
  });

  it('refuses, before anything is uploaded: no role, a role twice, a bad role, too many roles, no name, a file that is not a PDF', async () => {
    const h = harness();
    const notPdf = join(dir, 'notes.txt');
    writeFileSync(notPdf, 'hello');
    const refused: [string[], RegExp][] = [
      [['create', pdf, '--name', 'Lease'], /At least one --role is required/],
      [['create', pdf, '--name', 'Lease', '--role', 'tenant', '--role', 'tenant=Other'], /The role tenant is given more than once/],
      [['create', pdf, '--name', 'Lease', '--role', 'Tenant One'], /Invalid --role "Tenant One"/],
      [['create', pdf, '--name', 'Lease', ...Array.from({ length: MAX_DEFAULT_PLACEMENTS + 1 }, (_, i) => ['--role', `r${i}`]).flat()], /at most 20 roles; got 21/],
      [['create', pdf, '--role', 'tenant'], /required option '--name <text>' not specified/],
      [['create', notPdf, '--name', 'Lease', '--role', 'tenant'], /notes\.txt is not a PDF/],
      [['create', join(dir, 'missing.pdf'), '--name', 'Lease', '--role', 'tenant'], /No such file/],
    ];
    for (const [argv, message] of refused) {
      expect(await h.run(...argv), argv.join(' ')).not.toBe(0);
      expect(h.err.join('\n'), argv.join(' ')).toMatch(message);
    }
    expect(h.api.uploadDocument).not.toHaveBeenCalled();
    expect(h.api.createTemplate).not.toHaveBeenCalled();
  });
});

describe('bkey docsign templates create --idempotency-key', () => {
  it('refuses a key too long or not printable before anything is uploaded, as text and as JSON', async () => {
    const h = harness();
    for (const key of ['k'.repeat(121), 'k'.repeat(129), '', 'caf\u00e9']) {
      expect(await h.run('create', pdf, '--name', 'Lease', '--role', 'tenant', '--idempotency-key', key), key).toBe(1);
      expect(h.err).toEqual(['Failed: --idempotency-key must be 1-120 printable ASCII characters']);
    }
    expect(await h.run('create', pdf, '--name', 'Lease', '--role', 'tenant', '--idempotency-key', 'k'.repeat(121), '--json')).toBe(1);
    expect(h.json().error).toMatchObject({ code: 'invalid_argument', reason: 'invalid_idempotency_key' });
    expect(h.api.uploadDocument).not.toHaveBeenCalled();
    expect(h.api.createTemplate).not.toHaveBeenCalled();
  });

  it('through the real SDK: the longest key allowed sends two headers the API takes, neither one that send derives', async () => {
    const key = 'k'.repeat(120);
    const sent: { url: string; key: string }[] = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, init: { headers: Record<string, string> }) => {
      sent.push({ url: String(url), key: init.headers['X-Idempotency-Key']! });
      const body = String(url).endsWith('/documents') ? { id: DOC, pageCount: 1 } : template();
      return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }));
    try {
      const out: string[] = [];
      const real = new BKey({ apiUrl: 'https://api.bkey.id', accessToken: 'tok' }).docSigning;
      const command = buildDocsignCommand({
        api: () => real,
        out: (line) => out.push(line),
        err: (line) => out.push(line),
        exit: (code): never => {
          throw new Exit(code);
        },
      });
      await command.parseAsync(['templates', 'create', pdf, '--name', 'Lease', '--role', 'tenant', '--idempotency-key', key], { from: 'user' });
      expect(out[0]).toBe(`Template created: ${ID}`);
    } finally {
      vi.unstubAllGlobals();
    }
    expect(sent).toEqual([
      { url: 'https://api.bkey.id/v1/doc-signing/documents', key: `${key}:tpl-doc` },
      { url: 'https://api.bkey.id/v1/doc-signing/templates', key: `${key}:tpl-new` },
    ]);
    // Within the API's 128, and none of the suffixes sendForSignature derives.
    for (const { key: header } of sent) {
      expect(header.length).toBeLessThanOrEqual(128);
      expect(header).not.toMatch(/:(upload|create|send)$/);
    }
  });
});

describe('bkey docsign templates use', () => {
  it('makes a draft by default, says nobody was asked, and does not send activate', async () => {
    const h = harness();
    h.api.useTemplate.mockResolvedValue(envelope('draft'));
    expect(await h.run('use', ID, '--signer', 'tenant=Ada <ada@example.com>', '--signer', 'agent=did:bkey:z6Mk')).toBe(0);
    expect(h.api.useTemplate).toHaveBeenCalledWith(
      ID,
      {
        recipients: [
          { roleKey: 'tenant', signerEmail: 'ada@example.com', name: 'Ada' },
          { roleKey: 'agent', signerDid: 'did:bkey:z6Mk' },
        ],
        title: undefined,
        message: undefined,
        expiresInDays: undefined,
      },
      { idempotencyKey: undefined },
    );
    expect('activate' in h.api.useTemplate.mock.calls[0]![1]).toBe(false);
    expect(h.out).toEqual([
      `Draft made from the template: ${ENVELOPE}`,
      '  Title:   Lease',
      '  Status:  draft',
      '  Expires: 2026-12-31T00:00:00.000Z',
      '  Signers:',
      '    pending  Ada <ada@example.com>',
      '',
      'Nobody has been asked to sign. Give --send to send a request when you use the template.',
    ]);
  });

  it('--send sends it, with the title, message, expiry and idempotency key given', async () => {
    const h = harness();
    h.api.useTemplate.mockResolvedValue(envelope('active'));
    expect(await h.run('use', ID, '--signer', 'tenant=ada@example.com', '--send', '--title', 'Lease 12', '--message', 'Please sign', '--expires-in-days', '7', '--idempotency-key', 'use-1')).toBe(0);
    expect(h.api.useTemplate).toHaveBeenCalledWith(
      ID,
      { recipients: [{ roleKey: 'tenant', signerEmail: 'ada@example.com' }], title: 'Lease 12', message: 'Please sign', expiresInDays: 7, activate: true },
      { idempotencyKey: 'use-1' },
    );
    expect(h.out[0]).toBe(`Sent for signature: ${ENVELOPE}`);
    expect(h.out.slice(-2)).toEqual(['Each signer gets a request on their phone and by email.', `Follow it with: bkey docsign status ${ENVELOPE}`]);
  });

  it('--json says whether it was sent by what the server answered, not by the flag', async () => {
    const h = harness();
    h.api.useTemplate.mockResolvedValue(envelope('draft'));
    expect(await h.run('use', ID, '--signer', 'tenant=ada@example.com', '--send', '--json')).toBe(0);
    expect(h.json()).toEqual({ envelope_id: ENVELOPE, sent: false, envelope: envelope('draft') });
    h.api.useTemplate.mockResolvedValue(envelope('active'));
    expect(await h.run('use', ID, '--signer', 'tenant=ada@example.com', '--send', '--json')).toBe(0);
    expect(h.json().sent).toBe(true);
  });

  it('refuses before any call: no signer, a signer with no role, a role filled twice', async () => {
    const h = harness();
    for (const [argv, message] of [
      [['use', ID], /At least one --signer <role>=<email-or-did> is required/],
      [['use', ID, '--signer', 'ada@example.com'], /Invalid --signer "ada@example.com": expected <role>=<email-or-did>/],
      [['use', ID, '--signer', 'tenant=ada@example.com', '--signer', 'tenant=ben@example.com'], /The role tenant is filled more than once/],
    ] as [string[], RegExp][]) {
      expect(await h.run(...argv), argv.join(' ')).toBe(1);
      expect(h.err.join('\n')).toMatch(message);
    }
    expect(h.api.useTemplate).not.toHaveBeenCalled();
  });

  it("reports the server's refusal: an archived template, a role with nobody in it", async () => {
    const h = harness();
    h.api.useTemplate.mockRejectedValue(new DocSigningError('failed_precondition', 'doc-signing: template is archived', { status: 412, reason: 'template_archived' }));
    expect(await h.run('use', ID, '--signer', 'tenant=ada@example.com', '--send')).toBe(1);
    expect(h.err).toEqual(['Failed: doc-signing: template is archived']);
    expect(h.out).toEqual([]);
    h.api.useTemplate.mockRejectedValue(new DocSigningError('invalid_argument', 'doc-signing: signer role tenant needs a recipient', { status: 400 }));
    expect(await h.run('use', ID, '--signer', 'agent=ada@example.com', '--json')).toBe(1);
    expect(h.json().error).toEqual({ code: 'invalid_argument', status: 400, message: 'doc-signing: signer role tenant needs a recipient' });
  });
});

describe('bkey docsign templates delete', () => {
  it('deletes nothing without --yes', async () => {
    const h = harness();
    expect(await h.run('delete', ID)).toBe(1);
    expect(h.err).toEqual([`Failed: Deleting a template cannot be undone. To delete ${ID}, give --yes.`]);
    expect(h.api.deleteTemplate).not.toHaveBeenCalled();
  });

  it('with --yes deletes it and says what that leaves alone', async () => {
    const h = harness();
    h.api.deleteTemplate.mockResolvedValue({ id: ID, deleted: true });
    expect(await h.run('delete', ID, '--yes')).toBe(0);
    expect(h.api.deleteTemplate).toHaveBeenCalledWith(ID);
    expect(h.out).toEqual([`Deleted template ${ID}. Requests already made from it are not changed.`]);
    expect(await h.run('delete', ID, '-y', '--json')).toBe(0);
    expect(h.json()).toEqual({ id: ID, deleted: true });
  });
});
