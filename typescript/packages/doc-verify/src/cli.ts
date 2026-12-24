// copyright © 2026 bkey inc. all rights reserved.

import { open } from 'node:fs/promises';
import { basename } from 'node:path';
import { parseArgs } from 'node:util';
import { DEFAULT_MAX_PDF_BYTES } from './extract.js';
import { exitCodeFor, formatResult } from './format.js';
import { BKEY_API_URL, fetchBkeyServerKeys, httpsDidResolver } from './network.js';
import type { VerifyOptions, VerifyResult } from './types.js';
import { failed, verifyPdf } from './verify.js';

export const USAGE = `Usage: bkey-doc-verify <signed.pdf> [options]

Check the signatures in a BKey-signed PDF from the file alone.
Makes no request unless --online is given.

Options:
  --original <pdf>  The document as it was before signing. Needed for "valid":
                    the signers signed that file's SHA-256.
  --online          Look up DIDs that are not named after their key, and fetch
                    BKey's public keys for email-link signers, over HTTPS.
  --api-url <url>   With --online: the BKey API to ask (default ${BKEY_API_URL}).
  --json            Print one JSON object instead of text.
  -h, --help        Show this help.

Exit code: 0 valid, 1 invalid, 2 unverifiable, 64 bad usage or unreadable file.`;

/** What the command reaches outside the process for. Replaced in tests. */
export interface CliIo {
  /** The file's bytes, or `too_large` when it is over `maxBytes` (it is then not read). */
  readFile: (path: string, maxBytes: number) => Promise<Uint8Array | 'too_large'>;
  out: (line: string) => void;
  err: (line: string) => void;
  fetch?: typeof fetch;
}

export const nodeIo: CliIo = {
  async readFile(path, maxBytes) {
    const handle = await open(path, 'r');
    try {
      const { size } = await handle.stat();
      if (size > maxBytes) return 'too_large';
      return new Uint8Array(await handle.readFile());
    } finally {
      await handle.close();
    }
  },
  out: (line) => console.log(line),
  err: (line) => console.error(line),
};

/** Run the command; returns the exit code. Never throws. */
export async function main(argv: string[], io: CliIo = nodeIo): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        original: { type: 'string' },
        online: { type: 'boolean', default: false },
        'api-url': { type: 'string' },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (err) {
    io.err(err instanceof Error ? err.message : 'bad arguments');
    io.err(USAGE);
    return 64;
  }
  const { values, positionals } = parsed;
  if (values.help) {
    io.out(USAGE);
    return 0;
  }
  if (positionals.length !== 1 || (values['api-url'] !== undefined && !values.online)) {
    io.err(positionals.length !== 1 ? 'Give exactly one PDF to check.' : '--api-url needs --online.');
    io.err(USAGE);
    return 64;
  }
  const path = positionals[0]!;
  const fail = (message: string) => {
    if (values.json) io.out(JSON.stringify({ file: path, error: message }));
    else io.err(message);
    return 64;
  };

  const options: VerifyOptions = {};
  let pdf: Uint8Array | 'too_large';
  try {
    pdf = await io.readFile(path, DEFAULT_MAX_PDF_BYTES);
  } catch {
    return fail(`Cannot read ${path}`);
  }
  if (values.original !== undefined) {
    let original: Uint8Array | 'too_large';
    try {
      original = await io.readFile(values.original, DEFAULT_MAX_PDF_BYTES);
    } catch {
      return fail(`Cannot read ${values.original}`);
    }
    if (original === 'too_large') return fail(`${values.original} is larger than this command reads.`);
    options.original = original;
  }
  if (values.online) {
    const network = { bkeyApiUrl: values['api-url'], fetch: io.fetch };
    options.resolveDid = httpsDidResolver(network);
    try {
      options.serverKeys = await fetchBkeyServerKeys(network);
    } catch {
      // Only email-link signers need these; without them they read as
      // unverifiable, which is the truth.
    }
  }

  const result: VerifyResult =
    pdf === 'too_large'
      ? failed('unverifiable', 'pdf_too_large', `The file is over ${DEFAULT_MAX_PDF_BYTES} bytes and was not read.`)
      : await verifyPdf(pdf, options);
  if (values.json) io.out(JSON.stringify({ file: path, online: values.online, ...result }));
  else for (const line of formatResult(result, basename(path))) io.out(line);
  return exitCodeFor(result);
}
