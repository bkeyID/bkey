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

import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open, realpath, stat } from 'node:fs/promises';
import { basename, isAbsolute, sep } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';

// The part of `bkey.docSigning` (@bkey/sdk 0.3.0 and later) these tools use,
// written out here so the example builds against whichever SDK is installed.
// With an older SDK, index.ts finds no `docSigning` and leaves the tools off.

type EnvelopeStatus = 'draft' | 'active' | 'finalizing' | 'completed' | 'voided' | 'expired' | 'failed';

export interface EnvelopeView {
  id: string;
  title: string;
  status: string;
  createdAt?: string;
  expiresAt?: string | null;
  completedAt?: string | null;
  voidedAt?: string | null;
  signers?: {
    signerName?: string | null;
    signerEmail?: string | null;
    signerDid?: string | null;
    role?: string;
    status: string;
    signedAt?: string | null;
    rejectedAt?: string | null;
  }[];
}

export interface DocSigningApi {
  sendForSignature(input: {
    file: Uint8Array;
    filename: string;
    title?: string;
    signingOrder?: 'parallel' | 'sequential';
    signers: { signerDid?: string; signerEmail?: string; signerName?: string; stepOrder?: number }[];
    expiresInDays?: number;
  }): Promise<{ envelope: EnvelopeView }>;
  get(id: string): Promise<EnvelopeView>;
  list(params: { status?: EnvelopeStatus; limit?: number }): Promise<{ items: EnvelopeView[] }>;
  void(id: string, opts: { reason?: string }): Promise<void>;
}

/** Result of asking the operator: go ahead, or the text to return instead. */
export type Approval = { approved: true; approver: string } | { approved: false; text: string };

/** What the operator is asked to approve. */
export interface ApprovalRequest {
  /** Shown on the phone. At most `MAX_APPROVAL_MESSAGE` characters. */
  message: string;
  /** The exact thing acted on: for a send, file name, SHA-256 and size. */
  resource: string;
  /** Everyone the action reaches. */
  recipient?: string;
}

export interface DocSigningToolsOptions {
  docSigning: DocSigningApi;
  /**
   * Ask the operator to approve an outward-facing action on their phone.
   * Leave out to send and void without asking.
   */
  approve?: (request: ApprovalRequest) => Promise<Approval>;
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
  // The SDK's DocSigningError, recognised by shape rather than by class.
  const e = err as { name?: unknown; code?: unknown; reason?: unknown; message?: unknown };
  if (e && e.name !== undefined && String(e.name).startsWith('DocSigning') && typeof e.code === 'string') {
    const reason = typeof e.reason === 'string' ? `/${e.reason}` : '';
    return text(`Document signing failed (${e.code}${reason}): ${String(e.message)}`, true);
  }
  return text(`Document signing failed: ${err instanceof Error ? err.message : String(err)}`, true);
}

function summary(envelope: EnvelopeView) {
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

export interface PdfFile {
  bytes: Uint8Array;
  filename: string;
  /** SHA-256 of `bytes`, lower-case hex. */
  sha256: string;
}

/**
 * Read a PDF the agent named, refusing anything that is not one.
 *
 * The file is opened once and every check is made on that open file: its
 * type and size come from the handle, the bytes are read from the handle, and
 * the path that passed the directory check is confirmed to be the very file
 * that was opened. Swapping the path afterwards changes nothing.
 */
export async function readPdf(
  filePath: string,
  allowedDir?: string,
  /** For tests: runs once the file is open, before the checks. */
  hooks: { afterOpen?: () => Promise<void> } = {},
): Promise<PdfFile> {
  if (!isAbsolute(filePath)) throw new Error('file_path must be an absolute path');
  if (!filePath.toLowerCase().endsWith('.pdf')) throw new Error('file_path must end in .pdf');

  // O_NONBLOCK: opening a FIFO for reading otherwise waits for a writer, and
  // a few such calls would tie up every file operation of the server. It has
  // no effect on a regular file, which is the only kind accepted below.
  const handle = await open(filePath, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    await hooks.afterOpen?.();
    const opened = await handle.stat();
    if (!opened.isFile()) throw new Error('file_path is not a file');
    if (opened.size > MAX_PDF_BYTES) throw new Error('The PDF is larger than 15 MB');

    // Resolved, so a symlink cannot lead out of the allowed directory.
    const real = await realpath(filePath);
    if (allowedDir) {
      const root = await realpath(allowedDir);
      if (!real.startsWith(root.endsWith(sep) ? root : root + sep)) {
        throw new Error('file_path is outside the directory this server may send from');
      }
    }
    const resolved = await stat(real);
    if (resolved.dev !== opened.dev || resolved.ino !== opened.ino) {
      throw new Error('file_path changed while it was being checked');
    }

    // Read from the handle, counting: the cap holds even if the file grows.
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const chunk = Buffer.alloc(64 * 1024);
      const { bytesRead } = await handle.read(chunk, 0, chunk.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > MAX_PDF_BYTES) throw new Error('The PDF is larger than 15 MB');
      chunks.push(chunk.subarray(0, bytesRead));
    }
    const bytes = Buffer.concat(chunks, total);
    if (!bytes.subarray(0, 1024).toString('latin1').includes('%PDF-')) {
      throw new Error('file_path is not a PDF');
    }
    return {
      bytes,
      filename: basename(real),
      sha256: createHash('sha256').update(bytes).digest('hex'),
    };
  } finally {
    await handle.close();
  }
}

/** The approval API's limit on the message shown to the operator. */
export const MAX_APPROVAL_MESSAGE = 500;
const MAX_TITLE_SHOWN = 60;
const MAX_FILENAME_SHOWN = 40;

/**
 * Characters that can hide or reorder text on screen without showing:
 * controls (Cc), format characters such as bidi overrides, isolates and
 * zero-width marks (Cf), and line and paragraph separators (Zl, Zp).
 */
const INVISIBLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const INVISIBLE_ALL = new RegExp(INVISIBLE.source, 'gu');

/**
 * Text the agent chose, made safe to show the operator: invisible characters
 * removed, whitespace collapsed to single spaces, double quotes of every kind
 * turned into apostrophes (the title is shown inside double quotes, and must
 * not be able to close them), at most `max` characters, cut with an ellipsis.
 */
export function shown(value: string, max: number): string {
  const line = value
    .replace(INVISIBLE_ALL, ' ')
    .replace(/["\u201c\u201d\u201e\u201f\u00ab\u00bb\uff02]/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
  return line.length > max ? `${line.slice(0, max - 1)}…` : line;
}

/** True for an address that can be shown exactly as it will be used. */
export function isPlainRecipient(value: string): boolean {
  return value.length > 0 && !INVISIBLE.test(value) && !/[\s,"]/.test(value);
}

/**
 * What the operator approves for a send. The recipients come first, before
 * anything the agent chose, and every one is there, always: the title and
 * file name are shortened to make room, the recipients never are, and they
 * are shown exactly (an address with invisible characters is refused, not
 * cleaned). If they still do not fit, there is no request, and the send is
 * refused. The file is named by its SHA-256 and size as well, so two files
 * called `nda.pdf` do not produce the same prompt.
 */
export function sendApprovalRequest(
  title: string,
  file: Pick<PdfFile, 'bytes' | 'filename' | 'sha256'>,
  recipients: string[],
): ApprovalRequest | null {
  if (recipients.length === 0 || !recipients.every(isPlainRecipient)) return null;
  const list = recipients.join(', ');
  const message =
    `Send for signature to ${recipients.length} ` +
    `${recipients.length === 1 ? 'person' : 'people'}: ${list}. ` +
    `Title "${shown(title, MAX_TITLE_SHOWN)}". ` +
    `File ${shown(file.filename, MAX_FILENAME_SHOWN)}, ${file.bytes.length} bytes, ` +
    `sha256 ${file.sha256.slice(0, 16)}…`;
  if (message.length > MAX_APPROVAL_MESSAGE) return null;
  return {
    message,
    resource: `${shown(file.filename, 200)} sha256:${file.sha256} bytes:${file.bytes.length}`,
    recipient: list,
  };
}

const envelopeId = z.string().uuid().describe('Id of the signature request (a UUID).');

const signer = z
  .object({
    email: z.string().email().max(254).optional().describe("The signer's email address."),
    did: z
      .string()
      .regex(/^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/)
      .max(200)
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
        const recipients = signers.map((s) => (s.email ?? s.did)!);
        const odd = recipients.filter((r) => !isPlainRecipient(r));
        if (odd.length > 0) {
          return text(
            `Not sent: ${odd.length} recipient address(es) contain invisible or formatting ` +
              'characters, spaces, commas or quotes. Give each address exactly as it is.',
            true,
          );
        }
        const file = await readPdf(file_path, allowedDir);
        const { bytes, filename } = file;
        if (approve) {
          const request = sendApprovalRequest(title, file, recipients);
          if (!request) {
            return text(
              `Not sent: the approval prompt cannot show all ${recipients.length} recipients ` +
                `(it holds ${MAX_APPROVAL_MESSAGE} characters), and the operator must see every one. ` +
                'Send to fewer people per request.',
              true,
            );
          }
          const approval = await approve(request);
          if (!approval.approved) return text(approval.text, true);
        }
        const { envelope } = await docSigning.sendForSignature({
          file: bytes,
          filename,
          title,
          signingOrder: sequential ? 'sequential' : undefined,
          signers: signers.map((s, i) => ({
            ...(s.did ? { signerDid: s.did } : { signerEmail: s.email! }),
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
          const approval = await approve({
            message: `Void signature request ${envelope_id}. Reason: ${shown(reason, 200)}`,
            resource: envelope_id,
          });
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
