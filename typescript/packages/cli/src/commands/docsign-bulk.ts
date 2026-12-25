// copyright © 2026 bkey inc. all rights reserved.

import type { Command } from 'commander';
import { readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  BULK_SEND_LIMITS,
  DocSigningError,
  type BulkSend,
  type BulkSendRow,
  type BulkSendRowProblem,
  type BulkSendRowStatus,
} from '@bkey/sdk';
import { printable } from '@bkey/doc-verify';
import { parseBulkCsv, problemList } from '../lib/docsign-csv.js';
import type { CommonOpts } from './docsign.js';
import type { DocsignCommandKit } from './docsign-templates.js';

/**
 * `bkey docsign bulk` — one template sent to a list of people, one signature
 * request for each row of a CSV file. The server makes and sends the requests
 * after `send` returns; `status` reads how far it is.
 */

/** The states a row has and the row filter takes (bkey-id-backend `bulk-send.types.ts:23`, `:78-80`). */
const ROW_STATUSES: BulkSendRowStatus[] = ['pending', 'sent', 'failed'];

function readCsv(given: string): string {
  const path = resolve(given);
  let size: number;
  try {
    const stat = statSync(path);
    if (!stat.isFile()) throw new Error('not a file');
    size = stat.size;
  } catch {
    throw new Error(`No such file: ${given}`);
  }
  // A row is longer as JSON than as CSV, so a larger file cannot fit.
  if (size > BULK_SEND_LIMITS.maxBodyBytes) {
    throw new Error(`${given} is larger than ${BULK_SEND_LIMITS.maxBodyBytes} bytes and was not read. Send it in parts.`);
  }
  return readFileSync(path, 'utf8');
}

export function formatBulkSend(batch: BulkSend): string[] {
  const { counts } = batch;
  const lines = [
    `Bulk send ${batch.id}`,
    `  Template: ${batch.templateId}`,
    `  Status:   ${batch.status}`,
    `  Rows:     ${batch.totalRows} (${counts.sent} sent, ${counts.pending} waiting, ${counts.failed} failed, ${counts.canceled} canceled)`,
    `  Created:  ${batch.createdAt}`,
  ];
  if (batch.title) lines.push(`  Title:    ${batch.title}`);
  if (batch.completedAt) lines.push(`  Completed: ${batch.completedAt}`);
  if (batch.canceledAt) lines.push(`  Canceled: ${batch.canceledAt}`);
  return lines.map(printable);
}

export function formatBulkSendRow(batch: BulkSend): string {
  const { counts } = batch;
  return printable(
    `${batch.id}  ${batch.status.padEnd(10)}  ${batch.createdAt}  ${counts.sent}/${batch.totalRows} sent`,
  );
}

function formatRow(row: BulkSendRow): string {
  const who = row.recipients.map((r) => r.signerEmail ?? r.signerDid ?? '').join(', ');
  const tail = row.status === 'sent' ? (row.envelopeId ?? '') : (row.failureReason ?? '');
  return printable(`    row ${row.rowIndex + 1}  ${row.status.padEnd(7)}  ${who}${tail ? `  ${tail}` : ''}`);
}

export function addBulkCommands(parent: Command, kit: DocsignCommandKit): void {
  const { deps, run, printJson, withCommon, principal, positiveInt } = kit;
  const { out } = deps;

  const bulk = parent
    .command('bulk')
    .description('Send one template to a list of people: one signature request for each row of a CSV file');

  // ── send ───────────────────────────────────────────────────────────

  withCommon(
    bulk
      .command('send <template-id>')
      .description(
        'Send a template to everyone in a CSV file, one signature request for each row. The requests are made and sent after this returns.',
      )
      .requiredOption(
        '--csv <file>',
        'The list. Its first line names the columns: email (or did), name and message for a template with one role; <role>.email, <role>.did and <role>.name for one with several. At most 500 rows.',
      )
      .option('--title <text>', "Title shown to signers (default: the template's name)")
      .option(
        '--message <text>',
        "A note kept with each request (default: the template's; signers do not see it yet). A row's message column replaces it.",
      )
      .option(
        '--expires-in-days <n>',
        "Days until each request expires (1-365; default: the template's)",
        positiveInt('--expires-in-days', 365),
      )
      .option('--skip-invalid', 'Send the rows the server accepts and record the others as failed. Without it one refused row stops the whole send')
      .option('-y, --yes', 'Send without being asked again')
      .option('--idempotency-key <key>', 'Make a retry of this exact command safe'),
  ).action(
    run(async (
      templateId: string,
      opts: CommonOpts & {
        csv: string;
        title?: string;
        message?: string;
        expiresInDays?: number;
        skipInvalid?: boolean;
        yes?: boolean;
        idempotencyKey?: string;
      },
    ) => {
      const { rows, lines } = parseBulkCsv(readCsv(opts.csv));
      if (!opts.yes) {
        throw new Error(
          `This sends ${rows.length} signature request${rows.length === 1 ? '' : 's'}, and each signer is asked on their phone and by email. To send, give --yes.`,
        );
      }
      const where = (p: BulkSendRowProblem) =>
        `line ${lines[p.rowIndex] ?? '?'}${p.role ? ` (${p.role})` : ''}: ${p.reason}`;
      let created;
      try {
        created = await deps.api(principal(opts)).bulkSend(
          templateId,
          {
            rows,
            title: opts.title,
            message: opts.message,
            expiresInDays: opts.expiresInDays,
            ...(opts.skipInvalid ? { skipInvalid: true } : {}),
          },
          { idempotencyKey: opts.idempotencyKey },
        );
      } catch (error) {
        if (!(error instanceof DocSigningError) || !error.problems?.length) throw error;
        // The server counts rows from 0; the person has a file with lines.
        const list = error.problems.map((p) => printable(where(p)));
        throw new DocSigningError(error.code, problemList('The list', list), {
          status: error.status,
          reason: error.reason,
          problems: error.problems.map((p) => ({ ...p, line: lines[p.rowIndex] ?? null })),
        });
      }
      const skipped = (created.skipped ?? []).map((p) => ({ ...p, line: lines[p.rowIndex] ?? null }));
      if (opts.json) return printJson({ bulk_send_id: created.id, bulk_send: created, skipped });
      out(`Bulk send queued: ${created.id}`);
      for (const line of formatBulkSend(created).slice(1)) out(line);
      if (skipped.length > 0) {
        out('  Not sent:');
        for (const p of skipped) out(printable(`    ${where(p)}`));
      }
      out('');
      out('Each signer gets a request on their phone and by email as their row is sent.');
      out(`Follow it with: bkey docsign bulk status ${templateId} ${created.id}`);
    }),
  );

  // ── status ─────────────────────────────────────────────────────────

  withCommon(
    bulk
      .command('status <template-id> <bulk-send-id>')
      .description('Show how far a bulk send is: how many rows are sent, waiting, failed and canceled')
      .option(
        '--rows <status>',
        `Also list the rows in this state: ${ROW_STATUSES.join(', ')}. A canceled row is a failed row with the reason "canceled"`,
      ),
  ).action(
    run(async (templateId: string, batchId: string, opts: CommonOpts & { rows?: string }) => {
      // `--rows ""` is a mistake, not "no rows": it is refused like any other unknown state.
      if (opts.rows !== undefined && !ROW_STATUSES.includes(opts.rows as BulkSendRowStatus)) {
        throw new Error(`--rows must be one of: ${ROW_STATUSES.join(', ')}`);
      }
      const api = deps.api(principal(opts));
      const status = opts.rows as BulkSendRowStatus | undefined;
      // Without --rows one row is asked for: the counts are what is shown.
      let page = await api.getBulkSend(templateId, batchId, status ? { status, limit: 200 } : { limit: 1 });
      const rows: BulkSendRow[] = status ? [...page.rows] : [];
      // At most 500 rows, 200 a page; the bound stops a server that never says "last".
      for (let i = 0; status && page.nextAfter !== null && i < 10; i++) {
        page = await api.getBulkSend(templateId, batchId, { status, limit: 200, after: page.nextAfter });
        rows.push(...page.rows);
      }
      const { rows: _rows, nextAfter: _next, ...batch } = page;
      if (opts.json) return printJson(status ? { bulk_send: batch, rows } : { bulk_send: batch });
      for (const line of formatBulkSend(batch)) out(line);
      if (!status) return;
      out(rows.length === 0 ? `  No rows are ${status}.` : `  Rows ${status}:`);
      for (const row of rows) out(formatRow(row));
    }),
  );

  // ── list ───────────────────────────────────────────────────────────

  withCommon(
    bulk
      .command('list <template-id>')
      .alias('ls')
      .description("List a template's bulk sends, newest first")
      .option('--limit <n>', 'How many to show (1-100; default 50)', positiveInt('--limit', 100)),
  ).action(
    run(async (templateId: string, opts: CommonOpts & { limit?: number }) => {
      const batches = await deps.api(principal(opts)).listBulkSends(templateId, { limit: opts.limit });
      if (opts.json) return printJson({ items: batches });
      if (batches.length === 0) return out('No bulk sends found.');
      for (const batch of batches) out(formatBulkSendRow(batch));
    }),
  );

  // ── cancel ─────────────────────────────────────────────────────────

  withCommon(
    bulk
      .command('cancel <template-id> <bulk-send-id>')
      .description('Stop the rows of a bulk send that are not sent yet. Requests already sent are not changed; void those one by one.'),
  ).action(
    run(async (templateId: string, batchId: string, opts: CommonOpts) => {
      const batch = await deps.api(principal(opts)).cancelBulkSend(templateId, batchId);
      if (opts.json) return printJson({ bulk_send: batch });
      for (const line of formatBulkSend(batch)) out(line);
    }),
  );
}
