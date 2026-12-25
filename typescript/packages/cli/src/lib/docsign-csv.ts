// copyright © 2026 bkey inc. all rights reserved.

import { BULK_SEND_LIMITS, type BulkSendRecipient, type BulkSendRowInput } from '@bkey/sdk';

/**
 * The list of `bkey docsign bulk send`, read from a CSV file.
 *
 * The API takes rows of recipients as JSON and knows nothing of CSV; the
 * columns are this command's. The first line names them:
 *
 *   email, did, name                         the one person of a one-role template
 *   <role>.email, <role>.did, <role>.name    the person who fills that role
 *   message                                  the row's own note
 *
 * The bounds are the server's (bkey-id-backend `bulk-send.types.ts` and the
 * recipient of `useTemplateInput`): at most 500 rows, 20 people in a row, an
 * address of 254 characters, a DID of 256, a name of 200, a note of 2000.
 */

const ROLE_KEY = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const LIMITS = { email: 254, did: 256, name: 200, message: 2000, people: 20 } as const;
const PARTS = ['email', 'did', 'name'] as const;
type Part = (typeof PARTS)[number];

/** How many problems are spelled out before the rest are only counted. */
export const MAX_PROBLEMS_SHOWN = 20;

export interface BulkCsv {
  rows: BulkSendRowInput[];
  /** The line of the file each row starts on: `lines[i]` is that of `rows[i]`. */
  lines: number[];
}

/**
 * RFC 4180 records with the line each starts on. A quoted cell may hold
 * commas, quotes ("") and line breaks. After its closing quote only a comma,
 * a line break or the end of the file may follow: text there is refused, not
 * joined to the cell, so `"ada@b.co"x` is never read as `ada@b.cox`.
 */
export function parseCsvRecords(text: string): { line: number; cells: string[] }[] {
  const records: { line: number; cells: string[] }[] = [];
  let cells: string[] = [];
  let cell = '';
  let quoted = false;
  // The cell's closing quote was just read: only a separator may follow.
  let closed = false;
  let line = 1;
  let start = 1;
  const end = () => {
    cells.push(cell);
    // A line with nothing on it is not a row.
    if (cells.some((c) => c.trim() !== '')) records.push({ line: start, cells });
    cells = [];
    cell = '';
    closed = false;
  };
  const src = text.replace(/^﻿/, '');
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!;
    if (quoted) {
      if (ch === '"' && src[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        quoted = false;
        closed = true;
      } else {
        if (ch === '\n') line++;
        cell += ch;
      }
    } else if (closed && ch !== ',' && ch !== '\n' && ch !== '\r') {
      throw new Error(`line ${line}: text after a closing quote`);
    } else if (ch === '"' && cell === '') quoted = true;
    else if (ch === ',') {
      cells.push(cell);
      cell = '';
      closed = false;
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && src[i + 1] === '\n') i++;
      end();
      line++;
      start = line;
    } else cell += ch;
  }
  if (quoted) throw new Error(`line ${start}: a quoted value is never closed`);
  end();
  return records;
}

type Column = { kind: 'message' } | { kind: 'person'; role: string | null; part: Part } | null;

function readHeader(cells: string[]): Column[] {
  const seen = new Set<string>();
  const columns = cells.map((raw): Column => {
    const name = raw.trim().toLowerCase();
    if (name === '') return null;
    if (seen.has(name)) throw new Error(`The column ${name} is given twice`);
    seen.add(name);
    if (name === 'message') return { kind: 'message' };
    if ((PARTS as readonly string[]).includes(name)) return { kind: 'person', role: null, part: name as Part };
    const dot = name.lastIndexOf('.');
    const role = name.slice(0, dot);
    const part = name.slice(dot + 1);
    if (dot > 0 && ROLE_KEY.test(role) && (PARTS as readonly string[]).includes(part)) {
      return { kind: 'person', role, part: part as Part };
    }
    throw new Error(
      `Unknown column "${raw.trim()}": the columns are email, did, name, message, and <role>.email, <role>.did, <role>.name`,
    );
  });
  const people = columns.filter((c) => c?.kind === 'person') as { role: string | null; part: Part }[];
  const roles = new Set(people.map((c) => c.role));
  if (roles.has(null) && roles.size > 1) {
    throw new Error('Give every person column a role (<role>.email), or none of them');
  }
  if (roles.size > LIMITS.people) throw new Error(`A row names at most ${LIMITS.people} people`);
  for (const role of roles) {
    if (!people.some((c) => c.role === role && c.part !== 'name')) {
      const prefix = role === null ? '' : `${role}.`;
      throw new Error(`The CSV needs a column ${prefix}email or ${prefix}did`);
    }
  }
  return columns;
}

/**
 * Read the CSV into rows. Every problem is found, not only the first, and
 * each names its line; with any problem nothing is returned.
 */
export function parseBulkCsv(text: string): BulkCsv {
  const records = parseCsvRecords(text);
  const header = records.shift();
  if (!header) throw new Error('The CSV is empty: its first line names the columns');
  const columns = readHeader(header.cells);
  if (records.length === 0) throw new Error('The CSV has no rows under its first line');
  if (records.length > BULK_SEND_LIMITS.maxRows) {
    throw new Error(
      `A bulk send takes at most ${BULK_SEND_LIMITS.maxRows} rows; the CSV has ${records.length}. Send it in parts.`,
    );
  }

  const problems: string[] = [];
  const rows: BulkSendRowInput[] = [];
  for (const { line, cells } of records) {
    const before = problems.length;
    const problem = (text: string) => problems.push(`line ${line}: ${text}`);
    if (cells.length > columns.length && cells.slice(columns.length).some((c) => c.trim() !== '')) {
      problem(`has ${cells.length} values for ${columns.length} columns`);
    }
    const people = new Map<string | null, Partial<Record<Part, string>>>();
    let message: string | undefined;
    columns.forEach((column, i) => {
      const value = (cells[i] ?? '').trim();
      if (!column || value === '') return;
      if (column.kind === 'message') message = value;
      else people.set(column.role, { ...people.get(column.role), [column.part]: value });
    });
    if (message !== undefined && message.length > LIMITS.message) {
      problem(`message is longer than ${LIMITS.message} characters`);
    }
    const recipients: BulkSendRecipient[] = [];
    for (const [role, who] of people) {
      const label = role === null ? '' : `${role}.`;
      if (who.email && who.did) problem(`give ${label}email or ${label}did, not both`);
      else if (!who.email && !who.did) problem(`${label}name is given without ${label}email or ${label}did`);
      else if (who.email && (!EMAIL.test(who.email) || who.email.length > LIMITS.email)) {
        problem(`${label}email is not an email address`);
      } else if (who.did && (!who.did.startsWith('did:') || who.did.length > LIMITS.did)) {
        problem(`${label}did is not a DID`);
      }
      if (who.name && who.name.length > LIMITS.name) {
        problem(`${label}name is longer than ${LIMITS.name} characters`);
      }
      recipients.push({
        ...(role === null ? {} : { roleKey: role }),
        ...(who.did ? { signerDid: who.did } : { signerEmail: who.email }),
        ...(who.name ? { name: who.name } : {}),
      });
    }
    if (recipients.length === 0 && problems.length === before) problem('names nobody');
    rows.push({ recipients, ...(message === undefined ? {} : { message }) });
  }
  if (problems.length > 0) throw new Error(problemList('The CSV', problems));
  return { rows, lines: records.map((r) => r.line) };
}

/** "<what> has 3 problems; nothing was sent:" and a line for each, the first `MAX_PROBLEMS_SHOWN` of them. */
export function problemList(what: string, problems: string[]): string {
  const shown = problems.slice(0, MAX_PROBLEMS_SHOWN).map((p) => `  ${p}`);
  const more = problems.length - shown.length;
  return [
    `${what} has ${problems.length} problem${problems.length === 1 ? '' : 's'}; nothing was sent:`,
    ...shown,
    ...(more > 0 ? [`  and ${more} more`] : []),
  ].join('\n');
}
