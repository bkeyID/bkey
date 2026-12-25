// copyright © 2026 bkey inc. all rights reserved.

// What the HTML checker does with the files a person chose. No DOM here, so
// the same code runs under the tests in Node. It imports nothing that can
// make a request: `../src/network.js` is never part of the page.

import { DEFAULT_MAX_PDF_BYTES } from '../src/extract.js';
import { formatResult, printable } from '../src/format.js';
import type { Status, VerifyOptions } from '../src/types.js';
import { echoExpected, failed, isDid, verifyPdf } from '../src/verify.js';

/** The part of a browser `File` this needs. */
export interface ChosenFile {
  name: string;
  size: number;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface CheckInput {
  signed: ChosenFile | null;
  original: ChosenFile | null;
  /** The expected DIDs as typed: separated by line breaks, spaces or commas. */
  expected: string;
}

export interface CheckOutput {
  /** The lines to show, exactly as the command prints them for a result. */
  lines: string[];
  /** The result's status; `error` when no check was made. */
  status: Status | 'error';
}

export const MESSAGES = {
  noFile: 'Choose the signed PDF to check.',
  notDid: 'Each expected signer must be a DID, such as did:bkey:z6Mk...',
  cannotRead: (name: string) => `Cannot read ${name}`,
  originalTooLarge: (name: string) => `${name} is larger than this page reads.`,
} as const;

const refused = (message: string): CheckOutput => ({ lines: [printable(message)], status: 'error' });

/** The DIDs typed into the box; undefined when the box is empty, as when `--signer` is not given. */
export function expectedSignersOf(text: string): string[] | undefined {
  const dids = text.split(/[\s,]+/).filter((did) => did !== '');
  return dids.length > 0 ? dids : undefined;
}

/**
 * Check the chosen files and say the result as the command would: the same
 * options, the same size limit, the same formatter. Never throws.
 */
export async function check(input: CheckInput): Promise<CheckOutput> {
  if (!input.signed) return refused(MESSAGES.noFile);
  const expectedSigners = expectedSignersOf(input.expected);
  if (expectedSigners?.some((did) => !isDid(did))) return refused(MESSAGES.notDid);
  const options: VerifyOptions = expectedSigners ? { expectedSigners } : {};

  if (input.original) {
    // A file over the limit is not read at all.
    if (input.original.size > DEFAULT_MAX_PDF_BYTES) return refused(MESSAGES.originalTooLarge(input.original.name));
    try {
      options.original = new Uint8Array(await input.original.arrayBuffer());
    } catch {
      return refused(MESSAGES.cannotRead(input.original.name));
    }
  }

  let pdf: Uint8Array | 'too_large' = 'too_large';
  if (input.signed.size <= DEFAULT_MAX_PDF_BYTES) {
    try {
      pdf = new Uint8Array(await input.signed.arrayBuffer());
    } catch {
      return refused(MESSAGES.cannotRead(input.signed.name));
    }
  }
  const result =
    pdf === 'too_large'
      ? echoExpected(failed('unverifiable', 'pdf_too_large', `The file is over ${DEFAULT_MAX_PDF_BYTES} bytes and was not read.`), options)
      : await verifyPdf(pdf, options);
  return { lines: formatResult(result, input.signed.name), status: result.status };
}
