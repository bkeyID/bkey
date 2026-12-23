// copyright © 2025-2026 bkey inc. all rights reserved.

/**
 * Document-signing tools for the BKey MCP server.
 *
 * The agent can send a PDF for signature, read where a request stands, list
 * requests and cancel one. It never signs: each signer approves on their own
 * phone, with a key that stays on it.
 *
 * Sending and cancelling reach other people, so by default both first ask the
 * operator to approve on their phone — the same `approve → verifyToken → act`
 * gate as `deploy_to_production`.
 */

import { readFile, realpath, stat } from 'node:fs/promises';
import { basename, isAbsolute, sep } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { DocSigningError, type BKey, type Envelope } from '@bkey/sdk';
import { z } from 'zod';

type DocSigning = BKey['docSigning'];

/** Result of asking the operator: go ahead, or the text to return instead. */
export type Approval = { approved: true; approver: string } | { approved: false; text: string };

export interface DocSigningToolsOptions {
  docSigning: DocSigning;
  /**
   * Ask the operator to approve an outward-facing action on their phone.
   * Leave out to send and void without asking.
   */
  approve?: (bindingMessage: string, resource: string) => Promise<Approval>;
  /** When set, only PDFs inside this directory may be sent. */
  allowedDir?: string;
}

/** The upload route takes about 15 MB of PDF. */
const MAX_PDF_BYTES = 15 * 1024 * 1024;

const text = (value: string, isError = false) => ({
  content: [{ type: 'text' as const, text: value }],
  ...(isError ? { isError: true } : {}),
});

function failure(err: unknown) {
  if (err instanceof DocSigningError) {
    const reason = err.reason ? `/${err.reason}` : '';
    return text(`Document signing failed (${err.code}${reason}): ${err.message}`, true);
  }
  return text(`Document signing failed: ${err instanceof Error ? err.message : String(err)}`, true);
}

function summary(envelope: Envelope) {
  return {
    id: envelope.id,
    title: envelope.title,
    status: envelope.status,
    expires_at: envelope.expiresAt ?? null,
    completed_at: envelope.completedAt ?? null,
    voided_at: envelope.voidedAt ?? null,
    signers: envelope.signers?.map((s) => ({
      name: s.signerName ?? null,
      email: s.signerEmail ?? null,
      did: s.signerDid ?? null,
      role: s.role,
      status: s.status,
      signed_at: s.signedAt ?? null,
      rejected_at: s.rejectedAt ?? null,
    })),
  };
}

/** Read a PDF the agent named, refusing anything that is not one. */
export async function readPdf(
  filePath: string,
  allowedDir?: string,
): Promise<{ bytes: Uint8Array; filename: string }> {
  if (!isAbsolute(filePath)) throw new Error('file_path must be an absolute path');
  if (!filePath.toLowerCase().endsWith('.pdf')) throw new Error('file_path must end in .pdf');
  // Resolved first, so a symlink cannot lead out of the allowed directory.
  const real = await realpath(filePath);
  if (allowedDir) {
    const root = await realpath(allowedDir);
    if (real !== root && !real.startsWith(root.endsWith(sep) ? root : root + sep)) {
      throw new Error('file_path is outside the directory this server may send from');
    }
  }
  const info = await stat(real);
  if (!info.isFile()) throw new Error('file_path is not a file');
  if (info.size > MAX_PDF_BYTES) throw new Error('The PDF is larger than 15 MB');
  const bytes = await readFile(real);
  if (!bytes.subarray(0, 1024).toString('latin1').includes('%PDF-')) {
    throw new Error('file_path is not a PDF');
  }
  return { bytes, filename: basename(real) };
}

const envelopeId = z.string().uuid().describe('Id of the signature request (a UUID).');

const signer = z
  .object({
    email: z.string().email().optional().describe("The signer's email address."),
    did: z
      .string()
      .regex(/^did:[a-z0-9]+:.+/)
      .optional()
      .describe("The signer's BKey DID, when known. Use instead of email."),
    name: z.string().min(1).max(200).optional().describe('Display name shown on the document.'),
  })
  .strict()
  .refine((s) => Boolean(s.email) !== Boolean(s.did), {
    message: 'Give exactly one of email or did',
  });

export function registerDocSigningTools(server: McpServer, opts: DocSigningToolsOptions): void {
  const { docSigning, approve, allowedDir } = opts;
  const gated = approve
    ? " Before anything is sent, the operator must approve on their own phone; if they decline, nothing happens."
    : '';

  server.registerTool(
    'send_document_for_signature',
    {
      title: 'Send a document for signature',
      description:
        'Uploads a local PDF and asks the listed people to sign it. Each signer gets a ' +
        'request on their phone (and by email) and approves it there with biometrics. ' +
        'This tool does not sign anything and cannot sign on anyone’s behalf; it returns ' +
        'as soon as the request is sent, not when it is signed. Sending contacts real ' +
        'people and cannot be unsent (it can be voided).' +
        gated,
      inputSchema: {
        file_path: z
          .string()
          .min(1)
          .describe('Absolute path of the PDF on this machine. Must end in .pdf, at most 15 MB.'),
        title: z.string().min(1).max(500).describe('Title the signers see, e.g. "Mutual NDA".'),
        signers: z.array(signer).min(1).max(20).describe('Who must sign. At least one.'),
        expires_in_days: z
          .number()
          .int()
          .min(1)
          .max(365)
          .optional()
          .describe('Days until the request expires. Default 30.'),
        sequential: z
          .boolean()
          .optional()
          .describe('True: signers sign one after another in the order listed. Default: all at once.'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async ({ file_path, title, signers, expires_in_days, sequential }) => {
      try {
        const { bytes, filename } = await readPdf(file_path, allowedDir);
        const names = signers.map((s) => s.email ?? s.did).join(', ');
        if (approve) {
          const approval = await approve(`Send "${title}" for signature to ${names}`.slice(0, 200), filename);
          if (!approval.approved) return text(approval.text, true);
        }
        const { envelope } = await docSigning.sendForSignature({
          file: bytes,
          filename,
          title,
          signingOrder: sequential ? 'sequential' : undefined,
          signers: signers.map((s, i) => ({
            ...(s.did ? { signerDid: s.did } : { signerEmail: s.email }),
            ...(s.name ? { signerName: s.name } : {}),
            ...(sequential ? { stepOrder: i + 1 } : {}),
          })),
          expiresInDays: expires_in_days,
        });
        return text(
          `Sent for signature. Nothing is signed yet: each signer must approve on their phone.\n` +
            JSON.stringify(summary(envelope), null, 2),
        );
      } catch (err) {
        return failure(err);
      }
    },
  );

  server.registerTool(
    'get_signature_request',
    {
      title: 'Get a signature request',
      description:
        'Reads one signature request: its status (draft, active, finalizing, completed, ' +
        'voided, expired, failed) and, per signer, whether they have signed or declined. ' +
        'Read-only; contacts nobody.',
      inputSchema: { envelope_id: envelopeId },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ envelope_id }) => {
      try {
        return text(JSON.stringify(summary(await docSigning.get(envelope_id)), null, 2));
      } catch (err) {
        return failure(err);
      }
    },
  );

  server.registerTool(
    'list_signature_requests',
    {
      title: 'List signature requests',
      description:
        'Lists the signature requests this account has created, newest first, with id, ' +
        'title and status. Read-only; contacts nobody.',
      inputSchema: {
        status: z
          .enum(['draft', 'active', 'finalizing', 'completed', 'voided', 'expired', 'failed'])
          .optional()
          .describe('Only requests in this status.'),
        limit: z.number().int().min(1).max(100).optional().describe('How many to return. Default 20.'),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ status, limit }) => {
      try {
        const page = await docSigning.list({ status, limit: limit ?? 20 });
        const rows = page.items.map((e) => ({
          id: e.id,
          title: e.title,
          status: e.status,
          created_at: e.createdAt,
        }));
        return text(JSON.stringify(rows, null, 2));
      } catch (err) {
        return failure(err);
      }
    },
  );

  server.registerTool(
    'void_signature_request',
    {
      title: 'Void a signature request',
      description:
        'Cancels a signature request that is not completed. Signers can no longer sign it, ' +
        'and it cannot be reopened; a completed request cannot be voided.' +
        gated,
      inputSchema: {
        envelope_id: envelopeId,
        reason: z.string().min(1).max(1000).describe('Why it is cancelled. Kept in the audit trail.'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ envelope_id, reason }) => {
      try {
        if (approve) {
          const approval = await approve(`Void signature request ${envelope_id}`, envelope_id);
          if (!approval.approved) return text(approval.text, true);
        }
        await docSigning.void(envelope_id, { reason });
        return text(`Voided ${envelope_id}. Signers can no longer sign it.`);
      } catch (err) {
        return failure(err);
      }
    },
  );
}
