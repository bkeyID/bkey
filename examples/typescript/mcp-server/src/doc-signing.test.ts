// copyright © 2025-2026 bkey inc. all rights reserved.

import assert from 'node:assert/strict';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { DocSigningError } from '@bkey/sdk';
import { registerDocSigningTools, type Approval, type DocSigningToolsOptions } from './doc-signing.js';

const ID = '3f0c8f5e-1d0a-4a52-9a53-0d6f7a1b2c3d';
const envelope = {
  id: ID,
  title: 'NDA',
  status: 'active',
  createdAt: '2026-12-01T00:00:00.000Z',
  signers: [{ signerEmail: 'alex@example.com', role: 'signer', status: 'notified' }],
};

type Recorded = { method: string; args: unknown[] };

async function connect(opts: {
  approve?: (message: string, resource: string) => Promise<Approval>;
  allowedDir?: string;
  fail?: Error;
}) {
  const recorded: Recorded[] = [];
  const record =
    (method: string, result: unknown) =>
    async (...args: unknown[]) => {
      recorded.push({ method, args });
      if (opts.fail) throw opts.fail;
      return result;
    };
  const docSigning = {
    sendForSignature: record('sendForSignature', { envelope, document: { id: 'doc-1' } }),
    get: record('get', envelope),
    list: record('list', { items: [envelope], nextCursor: null }),
    void: record('void', undefined),
  } as unknown as DocSigningToolsOptions['docSigning'];

  const server = new McpServer({ name: 'test', version: '0.0.0' });
  registerDocSigningTools(server, { docSigning, approve: opts.approve, allowedDir: opts.allowedDir });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test-client', version: '0.0.0' });
  await Promise.all([server.connect(serverSide), client.connect(clientSide)]);

  const call = async (name: string, args: Record<string, unknown>) => {
    const res = await client.callTool({ name, arguments: args });
    const content = res.content as { type: string; text: string }[];
    return { isError: res.isError === true, text: content.map((c) => c.text).join('\n') };
  };
  return { client, call, recorded };
}

let dir: string;
let pdf: string;

before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'bkey-mcp-docsign-'));
  pdf = join(dir, 'nda.pdf');
  await writeFile(pdf, '%PDF-1.7\n');
});

after(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('document-signing MCP tools', () => {
  let approvals: string[];
  const approveYes = async (message: string): Promise<Approval> => {
    approvals.push(message);
    return { approved: true, approver: 'did:bkey:operator' };
  };
  beforeEach(() => {
    approvals = [];
  });

  it('lists four tools; only the readers are marked read-only', async () => {
    const { client } = await connect({});
    const { tools } = await client.listTools();
    const hints = Object.fromEntries(tools.map((t) => [t.name, t.annotations?.readOnlyHint]));
    assert.deepEqual(hints, {
      send_document_for_signature: false,
      get_signature_request: true,
      list_signature_requests: true,
      void_signature_request: false,
    });
    const send = tools.find((t) => t.name === 'send_document_for_signature')!;
    assert.equal(send.annotations?.openWorldHint, true);
    assert.match(send.description ?? '', /does not sign anything/);
    assert.deepEqual(send.inputSchema.required?.slice().sort(), ['file_path', 'signers', 'title']);
  });

  it('send asks the operator first, then uploads and sends', async () => {
    const { call, recorded } = await connect({ approve: approveYes });
    const res = await call('send_document_for_signature', {
      file_path: pdf,
      title: 'NDA',
      signers: [{ email: 'alex@example.com', name: 'Alex' }, { did: 'did:bkey:sam' }],
      expires_in_days: 7,
      sequential: true,
    });

    assert.equal(res.isError, false);
    assert.match(res.text, /Nothing is signed yet/);
    assert.deepEqual(approvals, ['Send "NDA" for signature to alex@example.com, did:bkey:sam']);
    assert.equal(recorded.length, 1);
    const input = recorded[0]!.args[0] as Record<string, unknown>;
    assert.equal(Buffer.from(input.file as Uint8Array).toString(), '%PDF-1.7\n');
    assert.deepEqual(
      { ...input, file: undefined },
      {
        file: undefined,
        filename: 'nda.pdf',
        title: 'NDA',
        signingOrder: 'sequential',
        signers: [
          { signerEmail: 'alex@example.com', signerName: 'Alex', stepOrder: 1 },
          { signerDid: 'did:bkey:sam', stepOrder: 2 },
        ],
        expiresInDays: 7,
      },
    );
  });

  it('send does nothing when the operator declines', async () => {
    const { call, recorded } = await connect({
      approve: async () => ({ approved: false, text: 'Denied by operator on device.' }),
    });
    const res = await call('send_document_for_signature', {
      file_path: pdf,
      title: 'NDA',
      signers: [{ email: 'alex@example.com' }],
    });
    assert.equal(res.isError, true);
    assert.match(res.text, /Denied by operator/);
    assert.equal(recorded.length, 0);
  });

  it('send without a gate sends straight away', async () => {
    const { call, recorded } = await connect({});
    const res = await call('send_document_for_signature', {
      file_path: pdf,
      title: 'NDA',
      signers: [{ email: 'alex@example.com' }],
    });
    assert.equal(res.isError, false);
    assert.equal(recorded.length, 1);
  });

  it('send refuses a file that is not a PDF, a relative path, and a path outside the allowed directory', async () => {
    const outside = await mkdtemp(join(tmpdir(), 'bkey-mcp-outside-'));
    try {
      const notPdf = join(dir, 'notes.pdf');
      await writeFile(notPdf, 'plain text');
      const secret = join(outside, 'other.pdf');
      await writeFile(secret, '%PDF-1.7\n');
      const link = join(dir, 'link.pdf');
      await symlink(secret, link);

      const { call, recorded } = await connect({ approve: approveYes, allowedDir: dir });
      const send = (file_path: string) =>
        call('send_document_for_signature', {
          file_path,
          title: 'NDA',
          signers: [{ email: 'alex@example.com' }],
        });

      assert.match((await send(notPdf)).text, /not a PDF/);
      assert.match((await send('nda.pdf')).text, /absolute path/);
      assert.match((await send(join(dir, 'id_rsa'))).text, /must end in \.pdf/);
      assert.match((await send(secret)).text, /outside the directory/);
      assert.match((await send(link)).text, /outside the directory/);
      // Refused before the operator is asked, and before anything is uploaded.
      assert.deepEqual(approvals, []);
      assert.equal(recorded.length, 0);
    } finally {
      await rm(outside, { recursive: true, force: true });
    }
  });

  it('send rejects a signer with both or neither of email and did, and an unknown field', async () => {
    const { call, recorded } = await connect({});
    for (const signers of [
      [{ email: 'a@example.com', did: 'did:bkey:a' }],
      [{ name: 'Nobody' }],
      [{ email: 'a@example.com', role: 'cc' }],
      [],
    ]) {
      const res = await call('send_document_for_signature', { file_path: pdf, title: 'NDA', signers });
      assert.equal(res.isError, true, JSON.stringify(signers));
    }
    assert.equal(recorded.length, 0);
  });

  it('get and list read without asking the operator', async () => {
    const { call, recorded } = await connect({ approve: approveYes });
    const got = await call('get_signature_request', { envelope_id: ID });
    assert.equal(JSON.parse(got.text).status, 'active');
    assert.equal(JSON.parse(got.text).signers[0].email, 'alex@example.com');

    const listed = await call('list_signature_requests', { status: 'active' });
    assert.deepEqual(JSON.parse(listed.text), [
      { id: ID, title: 'NDA', status: 'active', created_at: '2026-12-01T00:00:00.000Z' },
    ]);
    assert.deepEqual(recorded, [
      { method: 'get', args: [ID] },
      { method: 'list', args: [{ status: 'active', limit: 20 }] },
    ]);
    assert.deepEqual(approvals, []);
  });

  it('get rejects an id that is not a UUID', async () => {
    const { call, recorded } = await connect({});
    assert.equal((await call('get_signature_request', { envelope_id: '../x' })).isError, true);
    assert.equal(recorded.length, 0);
  });

  it('void asks the operator, then voids with the reason', async () => {
    const { call, recorded } = await connect({ approve: approveYes });
    const res = await call('void_signature_request', { envelope_id: ID, reason: 'wrong file' });
    assert.equal(res.isError, false);
    assert.deepEqual(approvals, [`Void signature request ${ID}`]);
    assert.deepEqual(recorded, [{ method: 'void', args: [ID, { reason: 'wrong file' }] }]);
  });

  it('an API error comes back as a tool error with its code and reason', async () => {
    const { call } = await connect({
      fail: new DocSigningError('failed_precondition', 'doc-signing: cannot void a completed envelope', {
        status: 400,
        reason: 'already_completed',
      }),
    });
    const res = await call('void_signature_request', { envelope_id: ID, reason: 'x' });
    assert.equal(res.isError, true);
    assert.match(res.text, /failed_precondition\/already_completed/);
  });
});
