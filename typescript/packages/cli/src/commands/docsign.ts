// copyright © 2025-2026 bkey inc. all rights reserved.

import { Command, InvalidArgumentError } from 'commander';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import {
  BKey,
  DocSigningError,
  DocSigningIncompleteError,
  DocSigningTimeoutError,
  type EnvelopeStatus,
} from '@bkey/sdk';
import { createClient, resolveApiUrl, type RequireConfigOptions } from '../lib/config.js';
import {
  formatAuditEvent,
  formatEnvelope,
  formatEnvelopeRow,
  formatVerification,
  isPdf,
  isUuid,
  matchFingerprint,
  parseSigner,
  sha256Hex,
} from '../lib/docsign.js';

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

const defaultDeps: DocsignDeps = {
  api: (opts) => createClient(opts).docSigning,
  publicApi: () => new BKey({ apiUrl: resolveApiUrl() }).docSigning,
  fetch: (...args) => fetch(...args),
  out: (line) => console.log(line),
  err: (line) => console.error(line),
  exit: (code) => process.exit(code),
};

interface CommonOpts extends RequireConfigOptions {
  json?: boolean;
}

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

function positiveInt(label: string): (raw: string) => number {
  return (raw) => {
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 1) {
      throw new InvalidArgumentError(`${label} must be a positive whole number.`);
    }
    return n;
  };
}

function hint(err: DocSigningError): string {
  if (err.code === 'unauthenticated') return ' (run `bkey auth login`)';
  if (err.reason === 'not_completed') {
    return ' (unknown id, or not every signer has signed yet)';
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

  const printJson = (value: unknown): void => out(JSON.stringify(value, null, 2));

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
        'A signer: an email address or a DID, optionally "Name <address>". Repeatable.',
        (value: string, all: string[]) => [...all, value],
        [] as string[],
      )
      .option('--title <text>', 'Title shown to signers (default: the file name)')
      .option(
        '--message <text>',
        'A note kept with the request (the envelope description; signers do not see it yet)',
      )
      .option('--expires-in-days <n>', 'Days until the request expires (1-365; server default 30)', positiveInt('--expires-in-days'))
      .option('--sequential', 'Signers sign one after another, in the order given')
      .option('--idempotency-key <key>', 'Make a retry of this exact command safe')
      .option('--wait', 'Wait until every signer has signed')
      .option('--timeout <seconds>', 'With --wait: give up after this long (default: 300)', positiveInt('--timeout')),
  ).action(
    run(async (
      file: string,
      opts: CommonOpts & {
        signer: string[];
        title?: string;
        message?: string;
        expiresInDays?: number;
        sequential?: boolean;
        idempotencyKey?: string;
        wait?: boolean;
        timeout?: number;
      },
    ) => {
      if (opts.signer.length === 0) throw new Error('At least one --signer is required');
      const signers = opts.signer.map(parseSigner).map((s, i) =>
        opts.sequential ? { ...s, stepOrder: i + 1 } : s,
      );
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
          expiresInDays: opts.expiresInDays,
        },
        { idempotencyKey: opts.idempotencyKey },
      );

      if (!opts.wait) {
        if (opts.json) return printJson({ envelope, document });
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
      try {
        const done = await api.waitForCompletion(envelope.id, {
          timeoutMs: (opts.timeout ?? 300) * 1000,
        });
        if (opts.json) return printJson({ envelope: done, document });
        out(`Completed: ${done.completedAt ?? ''}`.trimEnd());
        out(`Check it with: bkey docsign verify ${done.id}`);
      } catch (error) {
        if (error instanceof DocSigningTimeoutError && !opts.json) {
          printErr(`Still waiting on signers. The request stays open: bkey docsign status ${envelope.id}`);
          return exit(1);
        }
        if (error instanceof DocSigningIncompleteError && !opts.json) {
          printErr(`The request ended as ${error.envelope.status} before everyone signed.`);
          return exit(1);
        }
        if (opts.json && error instanceof DocSigningError) {
          // Keep the id reachable: the envelope exists whatever the wait did.
          printJson({
            envelope_id: envelope.id,
            error: { code: error.code, reason: error.reason, message: error.message },
          });
          return exit(1);
        }
        throw error;
      }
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
      .option('--limit <n>', 'How many to show (1-100; default 50)', positiveInt('--limit')),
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
      // Never a path from the server: only the last segment of its file name.
      const target = resolve(opts.output ?? (basename(link.filename) || `${id}.pdf`));
      if (existsSync(target) && !opts.force) {
        throw new Error(`${target} already exists (use --force to overwrite)`);
      }
      // The link is pre-signed: fetched without the bearer.
      const res = await deps.fetch(link.url, { signal: AbortSignal.timeout(120_000) });
      if (!res.ok) throw new Error(`Download failed: HTTP ${res.status}`);
      const bytes = new Uint8Array(await res.arrayBuffer());
      writeFileSync(target, bytes);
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

  // ── verify ─────────────────────────────────────────────────────────

  command
    .command('verify <id>')
    .description(
      'Check a completed request: every signer signed and every signature is valid. Public; needs no login.',
    )
    .option('--file <pdf>', "Also compare a local PDF's SHA-256 with the server's fingerprints")
    .option('--json', 'Machine-readable output on stdout')
    .action(
      run(async (id: string, opts: CommonOpts & { file?: string }) => {
        if (!isUuid(id)) {
          const looksLikeFile = existsSync(resolve(id));
          throw new Error(
            looksLikeFile
              ? `verify needs the request id: the API cannot look a document up by its hash yet. Use: bkey docsign verify <id> --file ${id}`
              : `"${id}" is not a request id`,
          );
        }
        let local: { path: string; sha256: string } | undefined;
        if (opts.file) {
          const path = resolve(opts.file);
          if (!existsSync(path)) throw new Error(`No such file: ${opts.file}`);
          local = { path, sha256: sha256Hex(readFileSync(path)) };
        }

        const verification = await deps.publicApi().verify(id);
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

  return command;
}

export const docsignCommand = buildDocsignCommand();
