// copyright © 2026 bkey inc. all rights reserved.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Command } from 'commander';
import { DocSigningError } from '@bkey/sdk';
import type { BulkSend } from '@bkey/sdk';
import { buildDocsignCommand, type DocsignDeps } from './docsign.js';
import { MAX_PROBLEMS_SHOWN, parseBulkCsv, parseCsvRecords } from '../lib/docsign-csv.js';

const TEMPLATE = '7a1b2c3d-1d0a-4a52-9a53-0d6f3f0c8f5e';
const BATCH = '9a53c0de-1d0a-4a52-9a53-0d6f3f0c8f5e';

class Exit extends Error {
  constructor(readonly code: number) {
    super(`exit ${code}`);
  }
}

const batch = (extra: Partial<BulkSend> = {}): BulkSend => ({
  id: BATCH,
  templateId: TEMPLATE,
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

function harness() {
  const api = { bulkSend: vi.fn(), getBulkSend: vi.fn(), listBulkSends: vi.fn(), cancelBulkSend: vi.fn() };
  const out: string[] = [];
  const err: string[] = [];
  const deps = {
    api: () => api,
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
  /** Run `bkey docsign bulk …`; resolves with the exit code (0 when it returned). */
  const run = async (...argv: string[]): Promise<number> => {
    const command = buildDocsignCommand(deps);
    quiet(command);
    out.length = 0;
    err.length = 0;
    try {
      await command.parseAsync(['bulk', ...argv], { from: 'user' });
      return 0;
    } catch (e) {
      if (e instanceof Exit) return e.code;
      const code = (e as { exitCode?: number }).exitCode;
      if (typeof code === 'number') return code;
      throw e;
    }
  };
  const json = (): any => JSON.parse(out.join('\n'));
  return { api, out, err, run, json };
}

let dir: string;
const csv = (text: string): string => {
  const path = join(dir, 'list.csv');
  writeFileSync(path, text);
  return path;
};
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'bkey-docsign-bulk-'));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('parseCsvRecords', () => {
  it('reads quoted values, doubled quotes, both line endings and a byte-order mark, and says where each record starts', () => {
    const text = '﻿email,name\r\n"ada@example.com","Lovelace, Ada"\n\n"ben@example.com","Ben ""the\nBuilder"""\ncy@example.com,';
    expect(parseCsvRecords(text)).toEqual([
      { line: 1, cells: ['email', 'name'] },
      { line: 2, cells: ['ada@example.com', 'Lovelace, Ada'] },
      { line: 4, cells: ['ben@example.com', 'Ben "the\nBuilder"'] },
      { line: 6, cells: ['cy@example.com', ''] },
    ]);
    expect(() => parseCsvRecords('email\n"ada@example.com')).toThrow('line 2: a quoted value is never closed');
  });

  it('refuses text after a closing quote instead of joining it to the cell', () => {
    expect(() => parseCsvRecords('email,name\n"ada@b.co"x,Ada')).toThrow('line 2: text after a closing quote');
    expect(() => parseCsvRecords('email,name\n"ada@b.co" ,Ada')).toThrow('line 2: text after a closing quote');
    expect(() => parseCsvRecords('name\n"Ben\nBuilder"x')).toThrow('line 3: text after a closing quote');
    expect(parseCsvRecords('a,b\n"x",""\r\n"y","z"')).toEqual([
      { line: 1, cells: ['a', 'b'] },
      { line: 2, cells: ['x', ''] },
      { line: 3, cells: ['y', 'z'] },
    ]);
  });
});

describe('parseBulkCsv', () => {
  it('reads the list of a one-role template: a person a row, by address or DID', () => {
    const { rows, lines } = parseBulkCsv('Email, DID ,name,message\nada@example.com,,Ada,\n\n,did:bkey:ben,,Hello Ben\n');
    expect(rows).toEqual([
      { recipients: [{ signerEmail: 'ada@example.com', name: 'Ada' }] },
      { recipients: [{ signerDid: 'did:bkey:ben' }], message: 'Hello Ben' },
    ]);
    expect(lines).toEqual([2, 4]);
  });

  it('reads a person for each role, and leaves out a role nobody fills in a row', () => {
    const { rows } = parseBulkCsv(
      'tenant.email,tenant.name,agent.did,agent.email\nada@example.com,Ada,did:bkey:agent,\nben@example.com,,,\n',
    );
    expect(rows).toEqual([
      { recipients: [{ roleKey: 'tenant', signerEmail: 'ada@example.com', name: 'Ada' }, { roleKey: 'agent', signerDid: 'did:bkey:agent' }] },
      { recipients: [{ roleKey: 'tenant', signerEmail: 'ben@example.com' }] },
    ]);
  });

  it('refuses a first line it cannot read, naming the column', () => {
    const bad: [string, RegExp][] = [
      ['', /The CSV is empty/],
      ['email\n', /no rows under its first line/],
      ['email,phone\na@b.co,1\n', /Unknown column "phone"/],
      ['email,Email\na@b.co,a@b.co\n', /The column email is given twice/],
      ['email,tenant.email\na@b.co,a@b.co\n', /Give every person column a role/],
      ['name,message\nAda,hi\n', /needs a column email or did/],
      ['tenant.email,agent.name\na@b.co,Bo\n', /needs a column agent.email or agent.did/],
      ['Tenant One.email\na@b.co\n', /Unknown column "Tenant One.email"/],
    ];
    for (const [text, message] of bad) expect(() => parseBulkCsv(text), text).toThrow(message);
  });

  it('finds every wrong row and names its line; nothing is returned', () => {
    const text = [
      'email,did,name,message',
      'ada@example.com,,Ada,',
      'not-an-address,,,',
      'ben@example.com,did:bkey:ben,,',
      ',,Cy,',
      ',key:cy,,',
      `dee@example.com,,${'n'.repeat(201)},${'m'.repeat(2001)}`,
      ',,,just a note',
      'eve@example.com,,,,,stray',
      `${'a'.repeat(250)}@example.com,,,`,
    ].join('\n');
    let message = '';
    try {
      parseBulkCsv(text);
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message.split('\n')).toEqual([
      'The CSV has 9 problems; nothing was sent:',
      '  line 3: email is not an email address',
      '  line 4: give email or did, not both',
      '  line 5: name is given without email or did',
      '  line 6: did is not a DID',
      '  line 7: message is longer than 2000 characters',
      '  line 7: name is longer than 200 characters',
      '  line 8: names nobody',
      '  line 9: has 6 values for 4 columns',
      '  line 10: email is not an email address',
    ]);
  });

  it("takes the server's 500 rows and no more, and spells out only the first problems", () => {
    const list = (n: number, cell = (i: number) => `p${i}@example.com`) =>
      ['email', ...Array.from({ length: n }, (_, i) => cell(i))].join('\n');
    expect(parseBulkCsv(list(500)).rows).toHaveLength(500);
    expect(() => parseBulkCsv(list(501))).toThrow('at most 500 rows; the CSV has 501');
    let message = '';
    try {
      parseBulkCsv(list(30, () => 'nobody'));
    } catch (e) {
      message = (e as Error).message;
    }
    const shown = message.split('\n');
    expect(shown).toHaveLength(MAX_PROBLEMS_SHOWN + 2);
    expect(shown[0]).toBe('The CSV has 30 problems; nothing was sent:');
    expect(shown.at(-1)).toBe('  and 10 more');
  });
});

describe('bkey docsign bulk send', () => {
  const LIST = 'email,name\nada@example.com,Ada\n\nben@example.com,Ben\n';

  it('sends nothing without --yes, and says how many requests it would send', async () => {
    const h = harness();
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST))).toBe(1);
    expect(h.api.bulkSend).not.toHaveBeenCalled();
    expect(h.err).toEqual([
      'Failed: This sends 2 signature requests, and each signer is asked on their phone and by email. To send, give --yes.',
    ]);
  });

  it('posts the rows of the CSV and says how to follow the bulk send', async () => {
    const h = harness();
    h.api.bulkSend.mockResolvedValue({ ...batch(), skipped: [] });
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST), '--yes', '--title', 'Lease', '--message', 'Note', '--expires-in-days', '7', '--idempotency-key', 'k1')).toBe(0);
    expect(h.api.bulkSend).toHaveBeenCalledWith(
      TEMPLATE,
      {
        rows: [
          { recipients: [{ signerEmail: 'ada@example.com', name: 'Ada' }] },
          { recipients: [{ signerEmail: 'ben@example.com', name: 'Ben' }] },
        ],
        title: 'Lease',
        message: 'Note',
        expiresInDays: 7,
      },
      { idempotencyKey: 'k1' },
    );
    expect(h.out).toEqual([
      `Bulk send queued: ${BATCH}`,
      `  Template: ${TEMPLATE}`,
      '  Status:   processing',
      '  Rows:     2 (0 sent, 2 waiting, 0 failed, 0 canceled)',
      '  Created:  2026-12-01T00:00:00.000Z',
      '',
      'Each signer gets a request on their phone and by email as their row is sent.',
      `Follow it with: bkey docsign bulk status ${TEMPLATE} ${BATCH}`,
    ]);
  });

  it('a CSV with a wrong row is refused before the API is called', async () => {
    const h = harness();
    expect(await h.run('send', TEMPLATE, '--csv', csv('email\nada@example.com\nnobody\n'), '--yes')).toBe(1);
    expect(h.api.bulkSend).not.toHaveBeenCalled();
    expect(h.err.join('\n')).toBe('Failed: The CSV has 1 problem; nothing was sent:\n  line 3: email is not an email address');
    // An empty --csv is not read as "no list": nothing is sent.
    expect(await h.run('send', TEMPLATE, '--csv', '', '--yes')).toBe(1);
    expect(h.err[0]).toBe('Failed: No such file: ');
    expect(await h.run('send', TEMPLATE, '--csv', join(dir, 'missing.csv'), '--yes')).toBe(1);
    expect(h.err[0]).toMatch(/^Failed: No such file: /);
    expect(await h.run('send', TEMPLATE, '--csv', csv(`email\n${'x'.repeat(4 * 1024 * 1024)}`), '--yes')).toBe(1);
    expect(h.err[0]).toMatch(/is larger than 4194304 bytes and was not read/);
  });

  it("names the file's lines when the server refuses rows, and never lets a reason draw on the terminal", async () => {
    const h = harness();
    const refused = () =>
      new DocSigningError('invalid_argument', 'doc-signing: 2 of 2 rows cannot be sent; nothing was queued', {
        status: 400,
        reason: 'bulk_send_rows_invalid',
        problems: [
          { rowIndex: 0, role: 'tenant', reason: 'signer role tenant needs\n\u001b[31ma recipient' },
          { rowIndex: 1, role: null, reason: 'same recipients as row 0' },
        ],
      });
    h.api.bulkSend.mockRejectedValue(refused());
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST), '--yes')).toBe(1);
    expect(h.err.join('\n').split('\n')).toEqual([
      'Failed: The list has 2 problems; nothing was sent:',
      '  line 2 (tenant): signer role tenant needs??[31ma recipient',
      '  line 4: same recipients as row 0',
    ]);
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST), '--yes', '--json')).toBe(1);
    expect(h.json().error).toMatchObject({
      code: 'invalid_argument',
      reason: 'bulk_send_rows_invalid',
      status: 400,
      problems: [{ rowIndex: 0, line: 2 }, { rowIndex: 1, line: 4 }],
    });
  });

  it('--json never writes a control character from the server raw: stdout holds its escape', async () => {
    const h = harness();
    const ESC = String.fromCharCode(27);
    const reason = `needs${ESC}[31m a recipient\u202e`;
    h.api.bulkSend.mockRejectedValueOnce(
      new DocSigningError('invalid_argument', 'doc-signing: 1 of 2 rows cannot be sent; nothing was queued', {
        status: 400,
        reason: 'bulk_send_rows_invalid',
        problems: [{ rowIndex: 0, role: null, reason }],
      }),
    );
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST), '--yes', '--json')).toBe(1);
    const refused = h.out.join('\n');
    h.api.bulkSend.mockResolvedValueOnce({ ...batch({ title: `Lease${ESC}[2J` }), skipped: [{ rowIndex: 1, role: null, reason }] });
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST), '--yes', '--skip-invalid', '--json')).toBe(0);
    const queued = h.out.join('\n');
    h.api.getBulkSend.mockResolvedValue({ ...batch(), rows: [{ rowIndex: 0, status: 'failed', recipients: [], message: null, envelopeId: null, failureReason: reason }], nextAfter: null });
    expect(await h.run('status', TEMPLATE, BATCH, '--rows', 'failed', '--json')).toBe(0);
    for (const raw of [refused, queued, h.out.join('\n')]) {
      // The bytes written, not the parsed object: nothing but line feeds below U+0020, and no override.
      expect(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e]/.test(raw)).toBe(false);
      expect(raw).toContain('needs\\u001b[31m a recipient\\u202e');
      expect(JSON.stringify(JSON.parse(raw))).toContain(JSON.stringify(reason).slice(1, -1));
    }
  });

  it('--skip-invalid asks the server to send the rest, and lists what was not sent by line', async () => {
    const h = harness();
    const skipped = [{ rowIndex: 1, role: null, reason: 'same recipients as row 0' }];
    h.api.bulkSend.mockResolvedValue({ ...batch({ acceptedRows: 1, counts: { pending: 1, sent: 0, failed: 1, canceled: 0 } }), skipped });
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST), '--yes', '--skip-invalid')).toBe(0);
    expect(h.api.bulkSend.mock.calls[0]![1]).toMatchObject({ skipInvalid: true });
    expect(h.out).toContain('  Not sent:');
    expect(h.out).toContain('    line 4: same recipients as row 0');
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST), '--yes', '--skip-invalid', '--json')).toBe(0);
    expect(h.json()).toMatchObject({ bulk_send_id: BATCH, skipped: [{ rowIndex: 1, line: 4 }] });
  });

  it('reports a deployment where bulk send is off as the API says it', async () => {
    const h = harness();
    h.api.bulkSend.mockRejectedValue(
      new DocSigningError('unavailable', 'doc-signing: bulk send is disabled on this deployment', { status: 503, reason: 'bulk_send_disabled' }),
    );
    expect(await h.run('send', TEMPLATE, '--csv', csv(LIST), '--yes')).toBe(1);
    expect(h.err).toEqual(['Failed: doc-signing: bulk send is disabled on this deployment']);
  });
});

describe('bkey docsign bulk status, list and cancel', () => {
  const row = (rowIndex: number, status: string, extra = {}) => ({
    rowIndex,
    status,
    recipients: [{ roleKey: 'tenant', signerEmail: `p${rowIndex}@example.com` }],
    message: null,
    envelopeId: null,
    failureReason: null,
    ...extra,
  });

  it('status shows the counts and asks for no page of rows it will not show', async () => {
    const h = harness();
    h.api.getBulkSend.mockResolvedValue({ ...batch({ status: 'completed', counts: { pending: 0, sent: 1, failed: 1, canceled: 0 }, completedAt: '2026-12-01T00:05:00.000Z' }), rows: [row(0, 'sent')], nextAfter: 0 });
    expect(await h.run('status', TEMPLATE, BATCH)).toBe(0);
    expect(h.api.getBulkSend).toHaveBeenCalledTimes(1);
    expect(h.api.getBulkSend).toHaveBeenCalledWith(TEMPLATE, BATCH, { limit: 1 });
    expect(h.out).toEqual([
      `Bulk send ${BATCH}`,
      `  Template: ${TEMPLATE}`,
      '  Status:   completed',
      '  Rows:     2 (1 sent, 0 waiting, 1 failed, 0 canceled)',
      '  Created:  2026-12-01T00:00:00.000Z',
      '  Completed: 2026-12-01T00:05:00.000Z',
    ]);
    expect(await h.run('status', TEMPLATE, BATCH, '--json')).toBe(0);
    expect(h.json()).toEqual({ bulk_send: expect.objectContaining({ id: BATCH, status: 'completed' }) });
  });

  it('status --rows reads every page of the rows in that state', async () => {
    const h = harness();
    h.api.getBulkSend
      .mockResolvedValueOnce({ ...batch(), rows: [row(0, 'failed', { failureReason: 'invalid: names\nnobody' })], nextAfter: 0 })
      .mockResolvedValueOnce({ ...batch(), rows: [row(4, 'failed', { failureReason: 'canceled' })], nextAfter: null });
    expect(await h.run('status', TEMPLATE, BATCH, '--rows', 'failed')).toBe(0);
    expect(h.api.getBulkSend.mock.calls.map((c) => c[2])).toEqual([
      { status: 'failed', limit: 200 },
      { status: 'failed', limit: 200, after: 0 },
    ]);
    expect(h.out.slice(-3)).toEqual([
      '  Rows failed:',
      '    row 1  failed   p0@example.com  invalid: names?nobody',
      '    row 5  failed   p4@example.com  canceled',
    ]);
    // A canceled row is a failed row; the server's filter has no fourth state.
    expect(await h.run('status', TEMPLATE, BATCH, '--rows', 'canceled')).toBe(1);
    const asked = h.api.getBulkSend.mock.calls.length;
    expect(await h.run('status', TEMPLATE, BATCH, '--rows', '')).toBe(1);
    expect(h.err).toEqual(['Failed: --rows must be one of: pending, sent, failed']);
    expect(h.api.getBulkSend.mock.calls.length).toBe(asked);
    expect(await h.run('status', TEMPLATE, BATCH, '--rows', 'done')).toBe(1);
    expect(h.err).toEqual(['Failed: --rows must be one of: pending, sent, failed']);
  });

  it('list and cancel call their routes', async () => {
    const h = harness();
    h.api.listBulkSends.mockResolvedValueOnce([batch()]).mockResolvedValueOnce([]);
    expect(await h.run('list', TEMPLATE, '--limit', '5')).toBe(0);
    expect(h.api.listBulkSends).toHaveBeenCalledWith(TEMPLATE, { limit: 5 });
    expect(h.out).toEqual([`${BATCH}  processing  2026-12-01T00:00:00.000Z  0/2 sent`]);
    expect(await h.run('list', TEMPLATE)).toBe(0);
    expect(h.out).toEqual(['No bulk sends found.']);
    h.api.cancelBulkSend.mockResolvedValue(batch({ status: 'canceled', canceledAt: '2026-12-01T00:01:00.000Z', counts: { pending: 0, sent: 1, failed: 0, canceled: 1 } }));
    expect(await h.run('cancel', TEMPLATE, BATCH)).toBe(0);
    expect(h.api.cancelBulkSend).toHaveBeenCalledWith(TEMPLATE, BATCH);
    expect(h.out).toContain('  Status:   canceled');
    expect(h.out).toContain('  Canceled: 2026-12-01T00:01:00.000Z');
  });
});
