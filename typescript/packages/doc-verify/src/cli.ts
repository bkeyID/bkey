// copyright © 2026 bkey inc. all rights reserved.

import { open } from 'node:fs/promises';
import { basename } from 'node:path';
import { parseArgs } from 'node:util';
import { DEFAULT_MAX_PDF_BYTES } from './extract.js';
import { exitCodeFor, formatResult, jsonLine, printable } from './format.js';
import { BKEY_API_URL, didDocumentUrl, fetchBkeyServerKeys, httpsDidResolver } from './network.js';
import type { VerifyOptions, VerifyResult } from './types.js';
import { echoExpected, failed, isDid, verifyPdf } from './verify.js';

export const USAGE = `Usage: bkey-doc-verify <signed.pdf> [options]

Check the signatures in a BKey-signed PDF from the file alone.
Makes no request unless --online is given.

Options:
  --original <pdf>  The document as it was before signing. Needed for "valid":
                    the signers signed that file's SHA-256.
  --signer <did>    A DID you expect to have signed, got from the signer and not
                    from this file. May be given more than once. Every one
                    must have signed, and nobody else may have: otherwise the
                    answer is not "valid".
  --online          Look up DIDs that are not named after their key, and fetch
                    BKey's public keys for signers who hold no key (an email
                    link, or a link from the sender), over HTTPS.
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
    // One handle for the check and the read, and the read itself is
    // bounded: a file that grows or is swapped after the check is still
    // never read past the limit.
    const handle = await open(path, 'r');
    try {
      const stat = await handle.stat();
      if (!stat.isFile()) throw new Error('not a file');
      if (stat.size > maxBytes) return 'too_large';
      const bytes = new Uint8Array(Math.min(stat.size, maxBytes) + 1);
      let length = 0;
      while (length < bytes.length) {
        const { bytesRead } = await handle.read(bytes, length, bytes.length - length, length);
        if (bytesRead === 0) break;
        length += bytesRead;
      }
      if (length > maxBytes) return 'too_large';
      // Longer than it was when measured: it changed under the read.
      if (length > stat.size) throw new Error('the file changed while it was read');
      return bytes.subarray(0, length);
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
        signer: { type: 'string', multiple: true },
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
  if (values.signer?.some((did) => !isDid(did))) {
    io.err('--signer takes a DID, such as did:bkey:z6Mk...');
    io.err(USAGE);
    return 64;
  }
  const path = positionals[0]!;
  const fail = (message: string) => {
    if (values.json) io.out(jsonLine({ file: path, error: message }));
    else io.err(printable(message));
    return 64;
  };

  const options: VerifyOptions = values.signer ? { expectedSigners: values.signer } : {};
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
  /** What --online tried and could not get: said in the result, never dropped. */
  let keysFailure: string | undefined;
  if (values.online) {
    const network = { bkeyApiUrl: values['api-url'], fetch: io.fetch };
    try {
      didDocumentUrl('did:bkey:z', network.bkeyApiUrl);
    } catch {
      return fail('--api-url must be an HTTPS URL with no user name or password in it.');
    }
    options.resolveDid = httpsDidResolver(network);
    try {
      options.serverKeys = await fetchBkeyServerKeys(network);
    } catch (err) {
      // Only signers with no key of their own need these. Without them they read as
      // unverifiable, which is the truth; why there are none is said below.
      const why = err instanceof Error ? err.message.slice(0, 200) : 'unknown error';
      keysFailure = `BKey's public keys could not be fetched from ${network.bkeyApiUrl ?? BKEY_API_URL} (${why}), so no signer who signed from a link, and so holds no key, could be checked. This says nothing about the document.`;
    }
  }

  const result: VerifyResult =
    pdf === 'too_large'
      ? echoExpected(failed('unverifiable', 'pdf_too_large', `The file is over ${DEFAULT_MAX_PDF_BYTES} bytes and was not read.`), options)
      : await verifyPdf(pdf, options);
  if (keysFailure !== undefined) {
    result.notChecked.unshift({ code: 'server_keys_fetch_failed', text: keysFailure });
    for (const signer of result.signers) {
      if (signer.reason === 'server_key_required') {
        signer.reason = 'server_key_fetch_failed';
        signer.detail = keysFailure;
      }
    }
    if (result.reason === 'server_key_required') {
      result.reason = 'server_key_fetch_failed';
      result.detail = keysFailure;
    }
  }
  if (values.json) io.out(jsonLine({ file: path, online: values.online, ...result }));
  else for (const line of formatResult(result, basename(path))) io.out(line);
  return exitCodeFor(result);
}
