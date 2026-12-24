// copyright © 2026 bkey inc. all rights reserved.

import { utf8Text } from './bytes.js';
import { readAttachment } from './pdf.js';

/** The name BKey attaches its proof under in every signed PDF. */
export const PROOF_FILE_NAME = 'bkey-sign-proof.json';

/** A PDF larger than this is not read unless the caller raises the limit. */
export const DEFAULT_MAX_PDF_BYTES = 64 * 1024 * 1024;
/** A proof larger than this is not read unless the caller raises the limit. */
export const DEFAULT_MAX_PROOF_BYTES = 4 * 1024 * 1024;

export interface ExtractOptions {
  maxPdfBytes?: number;
  maxProofBytes?: number;
}

/** Why no proof came out of a file. */
export type ExtractReason =
  /** What was passed in is not bytes. */
  | 'input_not_bytes'
  /** Larger than `maxPdfBytes`: not read. */
  | 'pdf_too_large'
  /** No `%PDF-` header. */
  | 'not_a_pdf'
  /** Cut short or damaged: its structure cannot be followed. */
  | 'pdf_malformed'
  /** A real PDF that uses something this reader does not handle (encryption, a rare filter). */
  | 'pdf_unsupported'
  /** Reading it would take more work than this reader allows for one file. */
  | 'pdf_limits_exceeded'
  /** More than one attached file could be the proof. */
  | 'proof_ambiguous'
  /** A PDF with no proof attached: not a BKey-signed copy. */
  | 'proof_missing'
  /** The attached proof is not UTF-8 JSON. */
  | 'proof_malformed';

export type ExtractResult =
  | { ok: true; proof: unknown }
  | {
      ok: false;
      /**
       * `invalid`: the file is not a readable BKey-signed PDF.
       * `unverifiable`: this reader could not read it; that says nothing
       * about the document.
       */
      status: 'invalid' | 'unverifiable';
      reason: ExtractReason;
      detail: string;
    };

const fail = (
  status: 'invalid' | 'unverifiable',
  reason: ExtractReason,
  detail: string,
): ExtractResult => ({ ok: false, status, reason, detail });

/**
 * Read the proof BKey attached to a signed PDF, as parsed JSON. Nothing in it
 * has been checked yet. Makes no request and reads no file: it works on the
 * bytes it is given. Never throws for anything in those bytes.
 */
export async function extractProof(
  pdf: Uint8Array | ArrayBuffer,
  options: ExtractOptions = {},
): Promise<ExtractResult> {
  const bytes = pdf instanceof ArrayBuffer ? new Uint8Array(pdf) : pdf;
  if (!(bytes instanceof Uint8Array)) {
    return fail('invalid', 'input_not_bytes', 'the input is not a Uint8Array or an ArrayBuffer');
  }
  const maxPdfBytes = options.maxPdfBytes ?? DEFAULT_MAX_PDF_BYTES;
  if (bytes.length > maxPdfBytes) {
    return fail(
      'unverifiable',
      'pdf_too_large',
      `the file is ${bytes.length} bytes; the limit is ${maxPdfBytes}`,
    );
  }
  // "%PDF-" within the first kilobyte, as readers accept.
  let header = '';
  for (const byte of bytes.subarray(0, 1024)) header += String.fromCharCode(byte);
  if (!header.includes('%PDF-')) return fail('invalid', 'not_a_pdf', 'the file is not a PDF');

  const read = await readAttachment(
    bytes,
    PROOF_FILE_NAME,
    options.maxProofBytes ?? DEFAULT_MAX_PROOF_BYTES,
  );
  if (!read.ok) {
    if (read.kind === 'malformed') return fail('invalid', 'pdf_malformed', read.detail);
    if (read.kind === 'ambiguous') return fail('invalid', 'proof_ambiguous', read.detail);
    if (read.kind === 'limit') return fail('unverifiable', 'pdf_limits_exceeded', read.detail);
    return fail('unverifiable', 'pdf_unsupported', read.detail);
  }
  if (read.bytes === null) {
    return fail('invalid', 'proof_missing', `the PDF has no ${PROOF_FILE_NAME} attached`);
  }
  const text = utf8Text(read.bytes);
  if (text === null) return fail('invalid', 'proof_malformed', 'the proof is not UTF-8 text');
  try {
    return { ok: true, proof: JSON.parse(text) as unknown };
  } catch {
    return fail('invalid', 'proof_malformed', 'the proof is not JSON');
  }
}
