// copyright © 2025-2026 bkey inc. all rights reserved.

import type { Command } from 'commander';
import { existsSync, readFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import {
  MAX_DEFAULT_PLACEMENTS,
  assertCompositeIdempotencyKey,
  defaultPlacement,
  type TemplateStatus,
} from '@bkey/sdk';
import type { RequireConfigOptions } from '../lib/config.js';
import {
  formatEnvelope,
  formatTemplate,
  formatTemplateRow,
  isPdf,
  parseRoleSigner,
  parseTemplateRole,
} from '../lib/docsign.js';
import type { CommonOpts, DocsignDeps } from './docsign.js';

/**
 * `bkey docsign templates` — a saved document with named roles, from which a
 * signature request is started by saying who fills each role.
 */

const TEMPLATE_STATUSES: TemplateStatus[] = ['active', 'archived'];

/** What `buildDocsignCommand` shares with its subcommands. */
export interface DocsignCommandKit {
  deps: DocsignDeps;
  run: <A extends unknown[]>(action: (...args: A) => Promise<void>) => (...args: A) => Promise<void>;
  printJson: (value: unknown) => void;
  withCommon: (cmd: Command) => Command;
  principal: (opts: CommonOpts) => RequireConfigOptions;
  positiveInt: (label: string, max?: number) => (raw: string) => number;
}

const collect = (value: string, all: string[]) => [...all, value];

/** The first value given twice, or null. */
function repeated(values: string[]): string | null {
  return values.find((value, i) => values.indexOf(value) !== i) ?? null;
}

export function addTemplateCommands(parent: Command, kit: DocsignCommandKit): void {
  const { deps, run, printJson, withCommon, principal, positiveInt } = kit;
  const { out } = deps;

  const templates = parent
    .command('templates')
    .alias('template')
    .description('Save a document with named roles, and start signature requests from it');

  // ── list ───────────────────────────────────────────────────────────

  withCommon(
    templates
      .command('list')
      .alias('ls')
      .description('List your templates, newest first')
      .option('--status <status>', `Only this status: ${TEMPLATE_STATUSES.join(', ')}`)
      .option('--limit <n>', 'How many to show (1-100; default 50)', positiveInt('--limit', 100)),
  ).action(
    run(async (opts: CommonOpts & { status?: string; limit?: number }) => {
      if (opts.status && !TEMPLATE_STATUSES.includes(opts.status as TemplateStatus)) {
        throw new Error(`--status must be one of: ${TEMPLATE_STATUSES.join(', ')}`);
      }
      const page = await deps.api(principal(opts)).listTemplates({
        status: opts.status as TemplateStatus | undefined,
        limit: opts.limit,
      });
      if (opts.json) return printJson(page);
      if (page.items.length === 0) return out('No templates found.');
      for (const template of page.items) out(formatTemplateRow(template));
    }),
  );

  // ── get ────────────────────────────────────────────────────────────

  withCommon(
    templates.command('get <id>').description('Show a template, its roles and how many fields each has'),
  ).action(
    run(async (id: string, opts: CommonOpts) => {
      const template = await deps.api(principal(opts)).getTemplate(id);
      if (opts.json) return printJson(template);
      for (const line of formatTemplate(template)) out(line);
    }),
  );

  // ── create ─────────────────────────────────────────────────────────

  withCommon(
    templates
      .command('create <file>')
      .description(
        'Upload a PDF and save it as a template. Each role is a signer with one signature box on the last page; nobody is asked to sign.',
      )
      .requiredOption('--name <text>', 'What the template is called')
      .option(
        '--role <role[=name]>',
        `A signer role: a short key, optionally with the name shown for it, "tenant=Tenant". Repeatable (at most ${MAX_DEFAULT_PLACEMENTS}).`,
        collect,
        [] as string[],
      )
      .option('--description <text>', 'A note kept with the template')
      .option('--message <text>', 'The note kept with each request made from it, unless `use` gives another')
      .option(
        '--expires-in-days <n>',
        'Days until a request made from it expires, unless `use` says otherwise (1-365)',
        positiveInt('--expires-in-days', 365),
      )
      .option('--sequential', 'Signers sign one after another, in the order the roles are given')
      .option('--idempotency-key <key>', 'Make a retry of this exact command safe'),
  ).action(
    run(async (
      file: string,
      opts: CommonOpts & {
        name: string;
        role: string[];
        description?: string;
        message?: string;
        expiresInDays?: number;
        sequential?: boolean;
        idempotencyKey?: string;
      },
    ) => {
      if (opts.role.length === 0) throw new Error('At least one --role is required');
      if (opts.role.length > MAX_DEFAULT_PLACEMENTS) {
        throw new Error(
          `A template made from the CLI has at most ${MAX_DEFAULT_PLACEMENTS} roles; got ${opts.role.length}`,
        );
      }
      const parsed = opts.role.map(parseTemplateRole);
      const twice = repeated(parsed.map((role) => role.key));
      if (twice) throw new Error(`The role ${twice} is given more than once`);
      const roles = parsed.map((role, i) => (opts.sequential ? { ...role, stepOrder: i + 1 } : role));
      // Before the upload: both requests derive a key from this one, and a key
      // too long for the second would leave a document uploaded for nothing.
      assertCompositeIdempotencyKey(opts.idempotencyKey, '--idempotency-key');
      const path = resolve(file);
      if (!existsSync(path)) throw new Error(`No such file: ${file}`);
      const bytes = readFileSync(path);
      if (!isPdf(bytes)) throw new Error(`${file} is not a PDF`);

      const api = deps.api(principal(opts));
      const key = opts.idempotencyKey;
      const document = await api.uploadDocument(
        { file: bytes, filename: basename(path) },
        // Not `:upload`, which `send` derives for the same route: one key
        // given to both commands must not replay the other's upload.
        { idempotencyKey: key === undefined ? undefined : `${key}:tpl-doc` },
      );
      const template = await api.createTemplate(
        {
          documentId: document.id,
          name: opts.name,
          description: opts.description,
          signingOrder: opts.sequential ? 'sequential' : undefined,
          defaultExpiryDays: opts.expiresInDays,
          defaultMessage: opts.message,
          roles,
          // The CLI gives no way to say where each signature goes: the same
          // default boxes `send` uses, one for each role.
          fields: roles.map((role, i) => ({ roleKey: role.key, ...defaultPlacement(i, document.pageCount) })),
        },
        { idempotencyKey: key === undefined ? undefined : `${key}:tpl-new` },
      );
      if (opts.json) return printJson({ template_id: template.id, template, document });
      out(`Template created: ${template.id}`);
      for (const line of formatTemplate(template).slice(1)) out(line);
      out('');
      out(`Use it with: bkey docsign templates use ${template.id} --signer <role>=<email-or-did>`);
    }),
  );

  // ── use ────────────────────────────────────────────────────────────

  withCommon(
    templates
      .command('use <id>')
      .description(
        'Start a signature request from a template by saying who fills each role. A draft unless --send is given: with --send each signer is asked, on their phone and by email.',
      )
      .option(
        '--signer <role=email-or-did>',
        'Who fills a role: the role\'s key, "=", then an email address or a DID, optionally "Name <address>". Repeatable, once for each role.',
        collect,
        [] as string[],
      )
      .option('--title <text>', "Title shown to signers (default: the template's name)")
      .option(
        '--message <text>',
        "A note kept with the request (default: the template's; signers do not see it yet)",
      )
      .option(
        '--expires-in-days <n>',
        "Days until the request expires (1-365; default: the template's)",
        positiveInt('--expires-in-days', 365),
      )
      .option('--send', 'Send the request now. Without it a draft is made and nobody is asked')
      .option(
        '--idempotency-key <key>',
        'Make a retry of this exact command safe after a timeout. Only a success is replayed: if --send was refused, the draft is kept (bkey docsign list) and running this again makes another',
      ),
  ).action(
    run(async (
      id: string,
      opts: CommonOpts & {
        signer: string[];
        title?: string;
        message?: string;
        expiresInDays?: number;
        send?: boolean;
        idempotencyKey?: string;
      },
    ) => {
      if (opts.signer.length === 0) throw new Error('At least one --signer <role>=<email-or-did> is required');
      const recipients = opts.signer.map(parseRoleSigner);
      const twice = repeated(recipients.map((r) => r.roleKey));
      if (twice) throw new Error(`The role ${twice} is filled more than once`);
      const envelope = await deps.api(principal(opts)).useTemplate(
        id,
        {
          recipients,
          title: opts.title,
          message: opts.message,
          expiresInDays: opts.expiresInDays,
          ...(opts.send ? { activate: true } : {}),
        },
        { idempotencyKey: opts.idempotencyKey },
      );
      // What the server says, not what was asked: a draft is never called sent.
      const sent = envelope.status !== 'draft';
      if (opts.json) return printJson({ envelope_id: envelope.id, sent, envelope });
      out(sent ? `Sent for signature: ${envelope.id}` : `Draft made from the template: ${envelope.id}`);
      for (const line of formatEnvelope(envelope).slice(1)) out(line);
      out('');
      if (sent) {
        out('Each signer gets a request on their phone and by email.');
        out(`Follow it with: bkey docsign status ${envelope.id}`);
      } else {
        out('Nobody has been asked to sign. Give --send to send a request when you use the template.');
      }
    }),
  );

  // ── delete ─────────────────────────────────────────────────────────

  withCommon(
    templates
      .command('delete <id>')
      .description('Delete a template for good. Requests already made from it are not changed.')
      .option('-y, --yes', 'Delete without being asked again'),
  ).action(
    run(async (id: string, opts: CommonOpts & { yes?: boolean }) => {
      if (!opts.yes) {
        throw new Error(`Deleting a template cannot be undone. To delete ${id}, give --yes.`);
      }
      const result = await deps.api(principal(opts)).deleteTemplate(id);
      if (opts.json) return printJson(result);
      out(`Deleted template ${id}. Requests already made from it are not changed.`);
    }),
  );
}
