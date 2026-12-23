// copyright © 2025-2026 bkey inc. all rights reserved.

import assert from 'node:assert/strict';
import { mkdtemp, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { createHash } from 'node:crypto';
import {
  MAX_APPROVAL_MESSAGE,
  readPdf,
  registerDocSigningTools,
  sendApprovalRequest,
  type Approval,
  type ApprovalRequest,
  type DocSigningToolsOptions,
} from './doc-signing.js';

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
  approve?: (request: ApprovalRequest) => Promise<Approval>;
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
  let requests: ApprovalRequest[];
  const approveYes = async (request: ApprovalRequest): Promise<Approval> => {
    approvals.push(request.message);
    requests.push(request);
    return { approved: true, approver: 'did:bkey:operator' };
  };
  const PDF_SHA = createHash('sha256').update('%PDF-1.7\n').digest('hex');
  beforeEach(() => {
    approvals = [];
    requests = [];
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
    assert.deepEqual(approvals, [
      `Send "NDA" for signature to 2 people: alex@example.com, did:bkey:sam. ` +
        `File nda.pdf, 9 bytes, sha256 ${PDF_SHA.slice(0, 16)}…`,
    ]);
    // The details bind the approval to the exact bytes and to every recipient.
    assert.equal(requests[0]!.resource, `nda.pdf sha256:${PDF_SHA} bytes:9`);
    assert.equal(requests[0]!.recipient, 'alex@example.com, did:bkey:sam');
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
    assert.deepEqual(approvals, [`Void signature request ${ID}. Reason: wrong file`]);
    assert.deepEqual(recorded, [{ method: 'void', args: [ID, { reason: 'wrong file' }] }]);
  });

  it('an API error comes back as a tool error with its code and reason', async () => {
    const { call } = await connect({
      // Shaped like the SDK's DocSigningError.
      fail: Object.assign(new Error('doc-signing: cannot void a completed envelope'), {
        name: 'DocSigningError',
        code: 'failed_precondition',
        status: 400,
        reason: 'already_completed',
      }),
    });
    const res = await call('void_signature_request', { envelope_id: ID, reason: 'x' });
    assert.equal(res.isError, true);
    assert.match(res.text, /failed_precondition\/already_completed/);
  });

  it('a long title never pushes a recipient out of the approval', async () => {
    const { call, recorded } = await connect({ approve: approveYes });
    const signers = Array.from({ length: 12 }, (_, i) => ({ email: `signer${i}@example.com` }));
    const res = await call('send_document_for_signature', {
      file_path: pdf,
      title: 'Harmless looking title '.repeat(21).trim().slice(0, 500),
      signers,
    });
    assert.equal(res.isError, false);
    assert.equal(recorded.length, 1);
    const message = approvals[0]!;
    assert.ok(message.length <= MAX_APPROVAL_MESSAGE, `message is ${message.length} chars`);
    for (const s of signers) assert.ok(message.includes(s.email), `${s.email} is shown`);
    assert.match(message, /to 12 people/);
    // The title is what gave way: 60 characters, ending in an ellipsis.
    assert.match(message, /^Send "Harmless looking title .{0,40}…" for signature/);
    assert.equal(/"(.*?)" for signature/.exec(message)![1]!.length, 60);
  });

  it('a title cannot fake extra lines in the prompt', () => {
    const request = sendApprovalRequest(
      'NDA"\n\nTo: boss@example.com\u0000',
      { bytes: new Uint8Array(3), filename: 'a.pdf', sha256: 'f'.repeat(64) },
      ['real@example.com'],
    )!;
    assert.ok(!/[\n\r\u0000]/.test(request.message));
    assert.match(request.message, /to 1 person: real@example.com\. File a\.pdf, 3 bytes, sha256 f{16}…$/);
  });

  it('refuses the send when the recipients cannot all be shown, and asks nobody', async () => {
    const { call, recorded } = await connect({ approve: approveYes });
    const signers = Array.from({ length: 20 }, (_, i) => ({
      email: `a-rather-long-mailbox-name-number-${i}@a-rather-long-company-name.example.com`,
    }));
    const res = await call('send_document_for_signature', { file_path: pdf, title: 'NDA', signers });
    assert.equal(res.isError, true);
    assert.match(res.text, /cannot show all 20 recipients/);
    assert.deepEqual(approvals, []);
    assert.equal(recorded.length, 0);
    assert.equal(
      sendApprovalRequest(
        'NDA',
        { bytes: new Uint8Array(1), filename: 'a.pdf', sha256: 'f'.repeat(64) },
        signers.map((s) => s.email),
      ),
      null,
    );
  });

  it('two different files with the same name produce different approvals', async () => {
    const other = await mkdtemp(join(tmpdir(), 'bkey-mcp-other-'));
    try {
      const twin = join(other, 'nda.pdf');
      await writeFile(twin, '%PDF-1.7\nsomething else');
      const { call } = await connect({ approve: approveYes });
      for (const file_path of [pdf, twin]) {
        await call('send_document_for_signature', {
          file_path,
          title: 'NDA',
          signers: [{ email: 'alex@example.com' }],
        });
      }
      assert.equal(requests.length, 2);
      assert.notEqual(requests[0]!.message, requests[1]!.message);
      assert.notEqual(requests[0]!.resource, requests[1]!.resource);
    } finally {
      await rm(other, { recursive: true, force: true });
    }
  });

  it('readPdf returns the bytes it hashed, and refuses a file over the cap', async () => {
    const file = await readPdf(pdf, dir);
    assert.equal(Buffer.from(file.bytes).toString(), '%PDF-1.7\n');
    assert.equal(file.sha256, PDF_SHA);
    assert.equal(file.filename, 'nda.pdf');

    const big = join(dir, 'big.pdf');
    await writeFile(big, Buffer.concat([Buffer.from('%PDF-1.7\n'), Buffer.alloc(15 * 1024 * 1024)]));
    await assert.rejects(readPdf(big, dir), /larger than 15 MB/);
    await rm(big);
  });

  it('readPdf refuses when the path stops naming the file it opened', async () => {
    // The path is replaced by another file while readPdf is running.
    const work = await mkdtemp(join(tmpdir(), 'bkey-mcp-swap-'));
    try {
      const target = join(work, 'doc.pdf');
      await writeFile(target, '%PDF-1.7\noriginal');
      const decoy = join(work, 'decoy.pdf');
      await writeFile(decoy, '%PDF-1.7\ndecoy');
      const pending = readPdf(target, work);
      await rename(decoy, target);
      const outcome = await pending.then(
        (file) => Buffer.from(file.bytes).toString(),
        (err: Error) => err.message,
      );
      // Either the swap landed after every check (the opened, original bytes
      // are returned) or it was detected. The decoy's bytes are never returned.
      assert.ok(
        outcome === '%PDF-1.7\noriginal' || /changed while it was being checked/.test(outcome),
        outcome,
      );
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  });
});
