// copyright © 2025-2026 bkey inc. all rights reserved.

import { Command, InvalidArgumentError } from 'commander';
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, statSync, writeFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import {
  BKey,
  DocSigningError,
  DocSigningIncompleteError,
  DocSigningTimeoutError,
  MAX_DEFAULT_PLACEMENTS,
  type EnvelopeStatus,
} from '@bkey/sdk';
import { DEFAULT_MAX_PDF_BYTES, exitCodeFor, formatResult, isDid, jsonLine, printable, verifyPdf } from '@bkey/doc-verify';
import {
  agentProfileExists,
  createClient,
  humanProfileExists,
  loadAgentConfig,
  loadConfig,
  resolveApiUrl,
  resolvePrincipal,
  resolveProfileName,
  type RequireConfigOptions,
} from '../lib/config.js';
import {
  MAX_FIELDS_FILE_BYTES,
  attachFields,
  formatAuditEvent,
  formatEnvelope,
  formatEnvelopeRow,
  formatRemind,
  formatVerification,
  isPdf,
  isUuid,
  matchFingerprint,
  parseGroups,
  parseSigner,
  publicApiUrl,
  repeatedSigner,
  safePdfName,
  sha256Hex,
  writeFileAtomic,
} from '../lib/docsign.js';
import { addBulkCommands } from './docsign-bulk.js';
import { addTemplateCommands } from './docsign-templates.js';

/**
 * `bkey docsign` — send a PDF for signature and follow it.
 *
 * Nothing here signs a document. Each signer approves on their own phone;
 * these commands ask, read the result, and check it.
 */

type DocSigning = BKey['docSigning'];

/** What the commands reach outside the process for. Replaced in tests. */
export interface DocsignDeps {
  /** The authenticated client for the selected principal and profile. */
  api: (opts: RequireConfigOptions) => DocSigning;
  /** A client with no credentials, for the public verify route. */
  publicApi: () => DocSigning;
  fetch: typeof fetch;
  out: (line: string) => void;
  err: (line: string) => void;
  exit: (code: number) => never;
}

/**
 * Why there are no credentials to act with, or null when there are. Checked
 * before `createClient`, which prints to stderr and ends the process itself
 * when a profile is missing — bypassing `--json`.
 */
export function missingCredentials(opts: RequireConfigOptions): string | null {
  if (process.env.BKEY_ACCESS_TOKEN) return null;
  if (process.env.BKEY_CLIENT_ID && process.env.BKEY_CLIENT_SECRET) return null;
  const who = resolvePrincipal(opts);
  const setup = who === 'human' ? '`bkey auth login`' : '`bkey auth setup-agent --save`';
  const name = resolveProfileName(who, opts);
  if (!name) return `Not logged in: no default ${who} profile. Run ${setup} first.`;
  const exists = who === 'human' ? humanProfileExists(name) : agentProfileExists(name);
  return exists ? null : `No ${who} profile named "${name}". Run ${setup} to create one.`;
}

const defaultDeps: DocsignDeps = {
  api: (opts) => {
    const missing = missingCredentials(opts);
    if (missing) throw new DocSigningError('unauthenticated', missing);
    return createClient(opts).docSigning;
  },
  publicApi: () =>
    new BKey({
      apiUrl: publicApiUrl({
        env: process.env,
        humanApiUrl: loadConfig()?.apiUrl,
        agentApiUrl: loadAgentConfig()?.apiUrl,
        fallback: resolveApiUrl(),
      }),
    }).docSigning,
  fetch: (...args) => fetch(...args),
  out: (line) => console.log(line),
  err: (line) => console.error(line),
  exit: (code) => process.exit(code),
};

export interface CommonOpts extends RequireConfigOptions {
  json?: boolean;
}

type VerifyOpts = CommonOpts & { file?: string; offline?: boolean; original?: string; signer?: string[] };

const ENVELOPE_STATUSES: EnvelopeStatus[] = [
  'draft',
  'active',
  'finalizing',
  'completed',
  'voided',
  'expired',
  'failed',
];

function withCommon(cmd: Command): Command {
  return cmd
    .option('--agent', 'Force agent mode')
    .option('--human', 'Force human mode (default)')
    .option('--profile <name>', 'Profile to use within the selected principal')
    .option('--json', 'Machine-readable output on stdout');
}

function principal(opts: CommonOpts): RequireConfigOptions {
  return { agent: opts.agent, human: opts.human, profile: opts.profile };
}

/** A plain positive whole number ("14", not "1e3", "0x10" or "14.0"), at most `max`. */
function positiveInt(label: string, max?: number): (raw: string) => number {
  return (raw) => {
    const n = /^[1-9][0-9]{0,8}$/.test(raw) ? Number(raw) : NaN;
    if (Number.isNaN(n) || (max !== undefined && n > max)) {
      throw new InvalidArgumentError(
        max === undefined
          ? `${label} must be a positive whole number.`
          : `${label} must be a whole number from 1 to ${max}.`,
      );
    }
    return n;
  };
}

/**
 * Read a PDF for the offline check through one handle: checked to be a
 * regular file, and never read past the size limit, even if the file grows
 * or is swapped after it was measured.
 */
function readPdfBounded(given: string): { path: string; bytes: Uint8Array } {
  const path = resolve(given);
  let fd: number;
  try {
    fd = openSync(path, 'r');
  } catch {
    throw new Error(`No such file: ${given}`);
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error(`No such file: ${given}`);
    const tooLarge = new Error(`${given} is larger than ${DEFAULT_MAX_PDF_BYTES} bytes and was not read`);
    if (stat.size > DEFAULT_MAX_PDF_BYTES) throw tooLarge;
    const bytes = new Uint8Array(stat.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const got = readSync(fd, bytes, length, bytes.length - length, length);
      if (got === 0) break;
      length += got;
    }
    if (length > DEFAULT_MAX_PDF_BYTES) throw tooLarge;
    if (length > stat.size) throw new Error(`${given} changed while it was being read`);
    return { path, bytes: bytes.subarray(0, length) };
  } finally {
    closeSync(fd);
  }
}

function readFieldsFile(given: string): string {
  if (given.trim() === '') throw new Error('--fields needs a file name; it was given empty');
  const path = resolve(given);
  if (!existsSync(path) || !statSync(path).isFile()) throw new Error(`No such file: ${given}`);
  if (statSync(path).size > MAX_FIELDS_FILE_BYTES) {
    throw new Error(`${given} is larger than ${MAX_FIELDS_FILE_BYTES} bytes and was not read`);
  }
  return readFileSync(path, 'utf8');
}

function hint(err: DocSigningError): string {
  if (err.code === 'unauthenticated' && !err.message.includes('`bkey auth')) {
    return ' (run `bkey auth login`)';
  }
  if (err.code === 'resource_exhausted' && err.retryAfterSeconds !== undefined) {
    return ` (retry in ${err.retryAfterSeconds}s)`;
  }
  return '';
}

export function buildDocsignCommand(overrides: Partial<DocsignDeps> = {}): Command {
  const deps: DocsignDeps = { ...defaultDeps, ...overrides };
  const { out, err: printErr } = deps;
  // Set before leaving, so the catch in `run` does not report the exit itself
  // as a failure when a test's `exit` throws instead of ending the process.
  let exiting = false;
  const exit = (code: number): never => {
    exiting = true;
    return deps.exit(code);
  };

  // Names, reasons and titles come from the server and from other people: a
  // control character in one is written as its \uXXXX escape, never raw.
  const printJson = (value: unknown): void => out(jsonLine(value, 2));

  /** Report a failure and exit 1. With --json the error goes to stdout as JSON. */
  const fail = (error: unknown, opts: CommonOpts): never => {
    const e = error instanceof Error ? error : new Error(String(error));
    const api = e instanceof DocSigningError ? e : null;
    if (opts.json) {
      printJson({
        error: {
          code: api?.code ?? 'error',
          ...(api?.reason ? { reason: api.reason } : {}),
          ...(api?.status ? { status: api.status } : {}),
          ...(api?.problems ? { problems: api.problems } : {}),
          message: e.message,
        },
      });
    } else {
      printErr(`Failed: ${e.message}${api ? hint(api) : ''}`);
    }
    return exit(1);
  };

  const run =
    <A extends unknown[]>(action: (...args: A) => Promise<void>) =>
    async (...args: A): Promise<void> => {
      // commander passes (…positionals, opts, command).
      const opts = (args[args.length - 2] ?? {}) as CommonOpts;
      exiting = false;
      try {
        await action(...args);
      } catch (error) {
        if (exiting) throw error;
        fail(error, opts);
      }
    };

  const command = new Command('docsign')
    .alias('doc-sign')
    .description('Send a PDF for signature, follow it, and verify the result');

  // ── send ───────────────────────────────────────────────────────────

  withCommon(
    command
      .command('send <file>')
      .description(
        'Upload a PDF and ask people to sign it. Each signer approves on their own phone.',
      )
      .option(
        '--signer <email-or-did>',
        'A signer: an email address or a DID, optionally "Name <address>". Repeatable (at most 20 signers in the whole request).',
        (value: string, all: string[]) => [...all, value],
        [] as string[],
      )
      .option(
        '--group <name:threshold:signers>',
        'A signer group, any <threshold> of whose members must sign: "Board:2:ada@example.com,ben@example.com,cy@example.com". Members are written as for --signer, separated by commas; put a name that holds a comma in double quotes. Repeatable (at most 5 groups of 2 to 20 members, and 20 signers in the whole request); a person is listed once. With --sequential, groups come after the --signer signers, each group one step.',
        (value: string, all: string[]) => [...all, value],
        [] as string[],
      )
      .option('--title <text>', 'Title shown to signers (default: the file name)')
      .option(
        '--message <text>',
        'A note kept with the request (the envelope description; signers do not see it yet)',
      )
      .option('--expires-in-days <n>', 'Days until the request expires (1-365; server default 30)', positiveInt('--expires-in-days', 365))
      .option('--sequential', 'Signers sign one after another, in the order given')
      .option(
        '--fields <json-file>',
        'Boxes for signers to fill in before they sign: a JSON file, an object whose keys are signers\' addresses and whose values are lists of fields, each { "type": "text" or "checkbox", "pageNumber", "x", "y", "width", "height" } with "label", "required", "prefill", "readOnly" and "options" as wanted',
      )
      .option('--idempotency-key <key>', 'Make a retry of this exact command safe')
      .option('--wait', 'Wait until every signer has signed')
      .option('--timeout <seconds>', 'With --wait: give up after this long (default: 300)', positiveInt('--timeout')),
  ).action(
    run(async (
      file: string,
      opts: CommonOpts & {
        signer: string[];
        group: string[];
        title?: string;
        message?: string;
        expiresInDays?: number;
        sequential?: boolean;
        fields?: string;
        idempotencyKey?: string;
        wait?: boolean;
        timeout?: number;
      },
    ) => {
      if (opts.signer.length === 0 && opts.group.length === 0) {
        throw new Error('At least one --signer or --group is required');
      }
      const { groups, members } = parseGroups(opts.group);
      const alone = opts.signer.map((value) => parseSigner(value));
      // With a group the steps are left to the SDK, which gives a group one
      // step whatever its size; without one they are the order given.
      const listed =
        groups.length > 0
          ? [...alone, ...members]
          : alone.map((s, i) => (opts.sequential ? { ...s, stepOrder: i + 1 } : s));
      // `--fields ""` is a mistake (an unset variable in a script), not "no fields".
      const signers =
        opts.fields !== undefined ? attachFields(readFieldsFile(opts.fields), listed) : listed;
      // The CLI gives no way to say where each signature goes, and the
      // default boxes on the last page hold this many.
      if (signers.length > MAX_DEFAULT_PLACEMENTS) {
        throw new Error(
          `A request sent from the CLI has at most ${MAX_DEFAULT_PLACEMENTS} signers in all, group members included; got ${signers.length}`,
        );
      }
      const twice = groups.length > 0 ? repeatedSigner(signers) : null;
      if (twice) {
        throw new Error(
          `${twice} is listed more than once: a person signs once, and cannot be in two groups or in a group and outside it`,
        );
      }
      const path = resolve(file);
      if (!existsSync(path)) throw new Error(`No such file: ${file}`);
      const bytes = readFileSync(path);
      if (!isPdf(bytes)) throw new Error(`${file} is not a PDF`);

      const api = deps.api(principal(opts));
      const { document, envelope } = await api.sendForSignature(
        {
          file: bytes,
          filename: basename(path),
          title: opts.title,
          description: opts.message,
          signingOrder: opts.sequential ? 'sequential' : undefined,
          signers,
          ...(groups.length > 0 ? { groups } : {}),
          expiresInDays: opts.expiresInDays,
        },
        { idempotencyKey: opts.idempotencyKey },
      );

      if (!opts.wait) {
        if (opts.json) return printJson({ envelope_id: envelope.id, sent: true, envelope, document });
        out(`Sent for signature: ${envelope.id}`);
        for (const line of formatEnvelope(envelope).slice(1)) out(line);
        out('');
        out('Each signer gets a request on their phone and by email.');
        out(`Follow it with: bkey docsign status ${envelope.id}`);
        return;
      }

      if (!opts.json) {
        out(`Sent for signature: ${envelope.id}`);
        out('Waiting for every signer to sign on their phone...');
      }
      let done;
      try {
        done = await api.waitForCompletion(envelope.id, {
          timeoutMs: (opts.timeout ?? 300) * 1000,
        });
      } catch (error) {
        const e = error instanceof Error ? error : new Error(String(error));
        const apiErr = e instanceof DocSigningError ? e : null;
        if (opts.json) {
          // One object, whatever went wrong, and always with the id: the
          // request exists and stays open however the wait ended.
          printJson({
            envelope_id: envelope.id,
            sent: true,
            completed: false,
            ...(e instanceof DocSigningIncompleteError || e instanceof DocSigningTimeoutError
              ? e.envelope
                ? { envelope: e.envelope }
                : {}
              : {}),
            error: {
              code: apiErr?.code ?? 'error',
              ...(apiErr?.reason ? { reason: apiErr.reason } : {}),
              ...(apiErr?.status ? { status: apiErr.status } : {}),
              message: e.message,
            },
          });
        } else if (e instanceof DocSigningTimeoutError) {
          printErr(`Still waiting on signers. The request stays open: bkey docsign status ${envelope.id}`);
        } else if (e instanceof DocSigningIncompleteError) {
          printErr(
            e.reason === 'group_threshold_unreachable'
              ? `${printable(e.message)}. It stays open until it is voided or expires: bkey docsign status ${envelope.id}`
              : `The request ended as ${e.envelope.status} before everyone signed.`,
          );
        } else {
          printErr(`Failed while waiting: ${e.message}${apiErr ? hint(apiErr) : ''}`);
          printErr(`The request was sent and stays open: bkey docsign status ${envelope.id}`);
        }
        return exit(1);
      }
      if (opts.json) return printJson({ envelope_id: done.id, sent: true, completed: true, envelope: done, document });
      out(`Completed: ${done.completedAt ?? ''}`.trimEnd());
      out(`Check it with: bkey docsign verify ${done.id}`);
    }),
  );

  // ── status ─────────────────────────────────────────────────────────

  withCommon(
    command.command('status <id>').description('Show a signature request and who has signed'),
  ).action(
    run(async (id: string, opts: CommonOpts) => {
      const envelope = await deps.api(principal(opts)).get(id);
      if (opts.json) return printJson(envelope);
      for (const line of formatEnvelope(envelope)) out(line);
    }),
  );

  // ── list ───────────────────────────────────────────────────────────

  withCommon(
    command
      .command('list')
      .alias('ls')
      .description('List your signature requests, newest first')
      .option('--status <status>', `Only this status: ${ENVELOPE_STATUSES.join(', ')}`)
      .option('--limit <n>', 'How many to show (1-100; default 50)', positiveInt('--limit', 100)),
  ).action(
    run(async (opts: CommonOpts & { status?: string; limit?: number }) => {
      if (opts.status && !ENVELOPE_STATUSES.includes(opts.status as EnvelopeStatus)) {
        throw new Error(`--status must be one of: ${ENVELOPE_STATUSES.join(', ')}`);
      }
      const page = await deps.api(principal(opts)).list({
        status: opts.status as EnvelopeStatus | undefined,
        limit: opts.limit,
      });
      if (opts.json) return printJson(page);
      if (page.items.length === 0) return out('No signature requests found.');
      for (const envelope of page.items) out(formatEnvelopeRow(envelope));
    }),
  );

  // ── void ───────────────────────────────────────────────────────────

  withCommon(
    command
      .command('void <id>')
      .description('Cancel a signature request that is not completed')
      .option('--reason <text>', 'Why (kept in the audit trail)'),
  ).action(
    run(async (id: string, opts: CommonOpts & { reason?: string }) => {
      await deps.api(principal(opts)).void(id, { reason: opts.reason });
      if (opts.json) return printJson({ id, voided: true });
      out(`Voided ${id}. Signers can no longer sign it.`);
    }),
  );

  // ── remind ─────────────────────────────────────────────────────────

  withCommon(
    command
      .command('remind <id>')
      .description(
        'Email a reminder to the signers who have not answered. Only for a request you sent that is still out for signature; the server limits how often a signer is reminded.',
      )
      .option('--signer-id <id>', 'Remind this signer only (an id from `status --json`)'),
  ).action(
    run(async (id: string, opts: CommonOpts & { signerId?: string }) => {
      const api = deps.api(principal(opts));
      const result = await api.remind(id, { signerId: opts.signerId });
      if (opts.json) return printJson(result);
      // Only to print names instead of ids: the reminders are already sent,
      // so a failure to read the request is not a failure of this command.
      const envelope = await api.get(id).catch(() => undefined);
      for (const line of formatRemind(result, envelope)) out(line);
    }),
  );

  // ── audit ──────────────────────────────────────────────────────────

  withCommon(
    command.command('audit <id>').description('Show the audit trail of a signature request'),
  ).action(
    run(async (id: string, opts: CommonOpts) => {
      const events = await deps.api(principal(opts)).auditTrail(id);
      if (opts.json) return printJson(events);
      if (events.length === 0) return out('No events recorded.');
      // The API returns newest first; a trail reads better oldest first.
      for (const event of [...events].reverse()) out(formatAuditEvent(event));
    }),
  );

  // ── download ───────────────────────────────────────────────────────

  withCommon(
    command
      .command('download <id>')
      .description(
        "Download the request's PDF as it was uploaded. The signed copy is emailed on completion; the API does not serve it yet.",
      )
      .option('-o, --output <file>', 'Where to write it (default: the original file name)')
      .option('--force', 'Overwrite an existing file'),
  ).action(
    run(async (id: string, opts: CommonOpts & { output?: string; force?: boolean }) => {
      const link = await deps.api(principal(opts)).downloadUrl(id);
      // Without -o the name comes from the server, so it is reduced to a
      // plain `<name>.pdf` in the current directory: no path, no dotfile.
      const target = resolve(opts.output ?? safePdfName(link.filename, id));
      const exists = () => new Error(`${target} already exists (use --force to overwrite)`);
      if (existsSync(target) && !opts.force) throw exists();
      // The link is pre-signed: fetched without the bearer.
      const res = await deps.fetch(link.url, { signal: AbortSignal.timeout(120_000) });
      if (!res.ok) throw new Error(`Download failed: HTTP ${res.status}`);
      const bytes = new Uint8Array(await res.arrayBuffer());
      // The same test as `send`: the link serves the PDF as uploaded.
      if (!isPdf(bytes)) {
        throw new Error('Download failed: what the link returned is not a PDF; nothing was written');
      }
      try {
        // 'wx' fails if the file appeared since the check above.
        writeFileSync(target, bytes, { flag: opts.force ? 'w' : 'wx' });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw exists();
        throw error;
      }
      const result = {
        id,
        path: target,
        bytes: bytes.length,
        sha256: sha256Hex(bytes),
        signed: false,
      };
      if (opts.json) return printJson(result);
      out(`Wrote ${target} (${bytes.length} bytes, sha256 ${result.sha256})`);
      out('This is the document as uploaded, without the signature stamps.');
    }),
  );

  // ── certificate ────────────────────────────────────────────────────

  withCommon(
    command
      .command('certificate <id>')
      .description(
        'Save the Certificate of Completion of a completed request: a PDF saying how it was signed. It is not the signed document.',
      )
      .option('-o, --output <file>', 'Where to write it (default: certificate-of-completion-<id>.pdf)')
      .option('--force', 'Overwrite an existing file'),
  ).action(
    run(async (id: string, opts: CommonOpts & { output?: string; force?: boolean }) => {
      // Before the request: the server draws and seals a PDF for each one.
      const exists = (path: string) => new Error(`${path} already exists (use --force to overwrite)`);
      if (opts.output && existsSync(resolve(opts.output)) && !opts.force) throw exists(resolve(opts.output));
      const certificate = await deps.api(principal(opts)).getCertificate(id);
      // Without -o the name comes from the server, so it is reduced to a
      // plain `<name>.pdf` in the current directory, as `download` does.
      const target = resolve(opts.output ?? safePdfName(certificate.filename, id));
      try {
        writeFileAtomic(target, certificate.bytes, Boolean(opts.force));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw exists(target);
        throw error;
      }
      const result = {
        id,
        path: target,
        bytes: certificate.bytes.length,
        sha256: sha256Hex(certificate.bytes),
        contentType: certificate.contentType,
      };
      if (opts.json) return printJson(result);
      out(`Wrote ${target} (${result.bytes} bytes, sha256 ${result.sha256})`);
      out('This is the Certificate of Completion: how the document was signed. It is not the signed document.');
    }),
  );

  // ── verify ─────────────────────────────────────────────────────────

  command
    .command('verify [id]')
    .description(
      'Check a completed request: every signer signed and every signature is valid. Public; needs no login. With --offline, check a signed PDF from the file alone, with no request to BKey.',
    )
    .option('--file <pdf>', "Also compare a local PDF's SHA-256 with the server's fingerprints")
    .option(
      '--offline',
      'Check the signatures in the proof inside --file. Makes no request; exit 0 valid, 1 invalid, 2 unverifiable',
    )
    .option(
      '--original <pdf>',
      'With --offline: the document as it was before signing. Needed for "valid": the signers signed its SHA-256',
    )
    .option(
      '--signer <did>',
      'With --offline: a DID you expect to have signed, got from the signer and not from the file. Repeatable. Every one must have signed and nobody else may have',
      (did: string, sofar: string[] = []) => [...sofar, did],
    )
    .option('--json', 'Machine-readable output on stdout')
    .action(
      run(async (id: string | undefined, opts: VerifyOpts) => {
        // A flag that does not go with the rest is said first, whatever else is wrong.
        if (opts.original && !opts.offline) throw new Error('--original is only used with --offline');
        if (opts.signer && !opts.offline) throw new Error('--signer is only used with --offline');
        if (opts.signer?.some((did) => !isDid(did))) throw new Error('--signer takes a DID, such as did:bkey:z6Mk...');
        if (opts.offline) {
          if (!opts.file) throw new Error('--offline needs --file <pdf>: the signed PDF to check');
          if (id !== undefined && !isUuid(id)) throw new Error(`"${id}" is not a request id`);
          const signed = readPdfBounded(opts.file);
          const original = opts.original ? readPdfBounded(opts.original) : undefined;
          // No client is built and nothing is fetched: the file is all there
          // is. An id given with the file must be the one the proof is for;
          // a sound proof for another request is invalid (envelope_mismatch).
          const result = await verifyPdf(signed.bytes, {
            original: original?.bytes,
            envelopeId: id,
            ...(opts.signer ? { expectedSigners: opts.signer } : {}),
          });
          const code = exitCodeFor(result);
          if (opts.json) {
            // Text from the file is escaped, so nothing in it acts on a terminal.
            out(
              jsonLine(
                {
                  ok: code === 0,
                  offline: true,
                  file: { path: signed.path, sha256: sha256Hex(signed.bytes) },
                  ...(original ? { original: { path: original.path, sha256: sha256Hex(original.bytes) } } : {}),
                  ...result,
                },
                2,
              ),
            );
          } else {
            for (const line of formatResult(result, basename(signed.path))) out(line);
          }
          if (code !== 0) exit(code);
          return;
        }
        if (id === undefined) {
          throw new Error(
            opts.file
              ? `verify needs the request id: the API cannot look a document up by its hash yet. Use: bkey docsign verify <id> --file ${opts.file}, or check the file alone with: bkey docsign verify --file ${opts.file} --offline`
              : 'verify needs a request id, or --file <pdf> --offline to check a signed PDF on its own',
          );
        }
        if (!isUuid(id)) {
          const looksLikeFile = existsSync(resolve(id));
          throw new Error(
            looksLikeFile
              ? `verify needs the request id: the API cannot look a document up by its hash yet. Use: bkey docsign verify <id> --file ${id}, or check the file alone with: bkey docsign verify --file ${id} --offline`
              : `"${id}" is not a request id`,
          );
        }
        let local: { path: string; sha256: string } | undefined;
        if (opts.file) {
          const path = resolve(opts.file);
          if (!existsSync(path)) throw new Error(`No such file: ${opts.file}`);
          local = { path, sha256: sha256Hex(readFileSync(path)) };
        }

        let verification;
        try {
          verification = await deps.publicApi().verify(id);
        } catch (error) {
          // This route answers 404 for an unknown id and for a request that
          // is not completed alike. Say both; the status is all that is read.
          if (error instanceof DocSigningError && error.status === 404) {
            throw new DocSigningError(
              'not_found',
              `No completed signed document for ${id}: the id is unknown, or signing is not finished`,
              { status: 404, reason: error.reason, cause: error },
            );
          }
          throw error;
        }
        const match = local ? matchFingerprint(local.sha256, verification) : undefined;
        // A file that is neither the signed copy nor the original fails the check.
        const ok = verification.verified && match !== 'none';

        if (opts.json) {
          printJson({
            ok,
            ...verification,
            ...(local ? { file: { ...local, match } } : {}),
          });
        } else {
          for (const line of formatVerification(verification)) out(line);
          if (local) {
            out(`  File:        sha256 ${local.sha256}`);
            out(
              match === 'signed_copy'
                ? '  The file is the signed copy.'
                : match === 'original'
                  ? '  The file is the original document, without the signature stamps.'
                  : '  The file matches NEITHER the signed copy nor the original.',
            );
          }
        }
        if (!ok) exit(1);
      }),
    );

  const kit = { deps, run, printJson, withCommon, principal, positiveInt };
  addTemplateCommands(command, kit);
  addBulkCommands(command, kit);

  return command;
}

export const docsignCommand = buildDocsignCommand();
