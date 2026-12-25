// copyright © 2025-2026 bkey inc. all rights reserved.

import { printable } from '@bkey/doc-verify';
import { createHash, randomBytes } from 'node:crypto';
import { linkSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fillInFieldProblem } from '@bkey/sdk';
import type {
  AuditEvent,
  Envelope,
  FillInField,
  RemindResult,
  SignerGroupInput,
  SignerShorthand,
  Template,
  TemplateRecipient,
  TemplateRoleInput,
  TemplateSummary,
  VerificationResult,
} from '@bkey/sdk';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUuid(value: string): boolean {
  return UUID.test(value);
}

/**
 * Parse one `--signer` value: an email address, a DID, or either of them with
 * a display name in front — `"Alex Doe <alex@example.com>"`.
 */
export function parseSigner(raw: string, flag = '--signer'): Exclude<SignerShorthand, string> {
  const value = raw.trim();
  const named = /^(.*)<([^<>]+)>$/.exec(value);
  const address = (named ? named[2]! : value).trim();
  const name = named ? named[1]!.trim().replace(/^"(.*)"$/, '$1').trim() : '';
  if (!address) throw new Error(`Invalid ${flag} "${raw}": expected an email address or a DID`);

  const who = address.startsWith('did:')
    ? { signerDid: address }
    : /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)
      ? { signerEmail: address }
      : null;
  if (!who) throw new Error(`Invalid ${flag} "${raw}": expected an email address or a DID`);
  return name ? { ...who, signerName: name } : who;
}

/** A template role's key, as the server takes it (bkey-id-backend `templates.types.ts` `roleKey`). */
const ROLE_KEY = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function roleKeyOf(raw: string, flag: string, example: string): { key: string; rest: string | null } {
  const at = raw.indexOf('=');
  const key = (at === -1 ? raw : raw.slice(0, at)).trim();
  if (!ROLE_KEY.test(key)) {
    throw new Error(
      `Invalid ${flag} "${raw}": expected ${example}, where the role is 1 to 64 of a-z, 0-9, "_" and "-"`,
    );
  }
  return { key, rest: at === -1 ? null : raw.slice(at + 1) };
}

/**
 * Parse one `--role` value of `templates create`: `tenant` or
 * `tenant=Tenant`. The name defaults to the key.
 */
export function parseTemplateRole(raw: string): TemplateRoleInput {
  const { key, rest } = roleKeyOf(raw, '--role', '<role> or <role>=<name>');
  const name = (rest ?? key).trim();
  if (!name) throw new Error(`Invalid --role "${raw}": the name after "=" is empty`);
  return { key, name };
}

/**
 * Parse one `--signer` value of `templates use`: a role and who fills it,
 * `tenant=ada@example.com`. The part after "=" is written as for
 * `send --signer`: an email address or a DID, optionally "Name <address>".
 */
export function parseRoleSigner(raw: string): TemplateRecipient {
  const { key, rest } = roleKeyOf(raw, '--signer', '<role>=<email-or-did>');
  if (rest === null) throw new Error(`Invalid --signer "${raw}": expected <role>=<email-or-did>`);
  const who = parseSigner(rest);
  return {
    roleKey: key,
    ...(who.signerDid ? { signerDid: who.signerDid } : { signerEmail: who.signerEmail }),
    ...(who.signerName ? { name: who.signerName } : {}),
  };
}

/** A `--fields` file larger than this is not read. */
export const MAX_FIELDS_FILE_BYTES = 1024 * 1024;

/**
 * Give the signers of `send` the fill-in fields of a `--fields` file: a JSON
 * object whose keys are signers' addresses, as given to `--signer` or
 * `--group`, each with the list of fields that person fills in:
 *
 *   { "ada@example.com": [{ "type": "text", "label": "Company", "pageNumber": 1,
 *                           "x": 0.1, "y": 0.5, "width": 0.3, "height": 0.04 }] }
 *
 * Each field is checked as the API checks it (`fillInFieldProblem`).
 */
export function attachFields<S extends { signerDid?: string; signerEmail?: string }>(
  json: string,
  signers: S[],
): (S & { fields?: FillInField[] })[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error('--fields: the file is not JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error("--fields: expected an object whose keys are signers' addresses, each with a list of fields");
  }
  const fieldsOf = new Map<S, FillInField[]>();
  for (const [key, list] of Object.entries(parsed)) {
    const shown = printable(key);
    const address = key.trim();
    const signer = signers.find(
      (s) => s.signerDid === address || (s.signerEmail ?? '').toLowerCase() === address.toLowerCase(),
    );
    if (!signer || address === '') throw new Error(`--fields: ${shown} is not one of the signers`);
    if (fieldsOf.has(signer)) throw new Error(`--fields: ${shown} is given twice`);
    if (!Array.isArray(list)) throw new Error(`--fields: ${shown} needs a list of fields`);
    list.forEach((field, i) => {
      const problem = fillInFieldProblem(field);
      if (problem) throw new Error(`--fields: ${shown}, field ${i + 1} ${printable(problem)}`);
    });
    fieldsOf.set(signer, list as FillInField[]);
  }
  return signers.map((s) => (fieldsOf.get(s)?.length ? { ...s, fields: fieldsOf.get(s) } : s));
}

/** The server's bounds on signer groups (bkey-id-backend `QUORUM_LIMITS`). */
export const GROUP_LIMITS = { maxGroups: 5, minMembers: 2, maxMembers: 20 } as const;

type ParsedSigner = Exclude<SignerShorthand, string>;

/**
 * Parse the `--group` values of `send`: `"<name>:<threshold>:<signer>,<signer>,…"`,
 * each signer written as for `--signer` (a name with a comma goes in double
 * quotes). Any `threshold` of a group's members
 * must sign. Returns the groups and their members, each member tied to its
 * group by a key made here (`g1`, `g2`, …; the server does not keep it).
 *
 * Refuses only what the server is certain to refuse: more than 5 groups, a
 * group of fewer than 2 or more than 20 members, a threshold outside 1 to the
 * number of members, and two groups of one name. Everything else, and whether
 * groups are available at all, is the server's answer.
 */
export function parseGroups(raw: string[]): { groups: SignerGroupInput[]; members: ParsedSigner[] } {
  if (raw.length > GROUP_LIMITS.maxGroups) {
    throw new Error(`At most ${GROUP_LIMITS.maxGroups} --group are allowed, got ${raw.length}`);
  }
  const groups: SignerGroupInput[] = [];
  const members: ParsedSigner[] = [];
  for (const value of raw) {
    // The members may hold colons (a DID); the name and the threshold may not.
    const parts = /^([^:]*):([^:]*):(.*)$/s.exec(value);
    const name = parts?.[1]!.trim();
    const count = parts?.[2]!.trim() ?? '';
    if (!parts || !name || !/^[1-9][0-9]?$/.test(count)) {
      throw new Error(
        `Invalid --group "${value}": expected "<name>:<threshold>:<signer>,<signer>,…", e.g. "Board:2:ada@example.com,ben@example.com,cy@example.com"`,
      );
    }
    const list = splitMembers(parts[3]!, name);
    if (list.length < GROUP_LIMITS.minMembers || list.length > GROUP_LIMITS.maxMembers) {
      throw new Error(
        `Invalid --group "${name}": a group has ${GROUP_LIMITS.minMembers} to ${GROUP_LIMITS.maxMembers} members, got ${list.length}`,
      );
    }
    const threshold = Number(count);
    if (threshold > list.length) {
      throw new Error(
        `Invalid --group "${name}": the threshold must be from 1 to the number of members (${list.length}), got ${threshold}`,
      );
    }
    if (groups.some((group) => group.name.toLowerCase() === name.toLowerCase())) {
      throw new Error(`Two --group are named "${name}": each group needs its own name`);
    }
    const key = `g${groups.length + 1}`;
    groups.push({ key, name, threshold });
    for (const member of list) members.push({ ...parseSigner(member, '--group member'), group: key });
  }
  return { groups, members };
}

/**
 * Split a group's members on commas, but not on a comma inside double quotes
 * or angle brackets: `"Doe, Jane" <jane@example.com>` is one member, as it is
 * one `--signer`.
 */
function splitMembers(raw: string, group: string): string[] {
  const members: string[] = [];
  let current = '';
  let quoted = false;
  let angled = false;
  for (const char of raw) {
    if (char === '"') quoted = !quoted;
    else if (!quoted && char === '<') angled = true;
    else if (!quoted && char === '>') angled = false;
    if (char === ',' && !quoted && !angled) {
      members.push(current);
      current = '';
    } else {
      current += char;
    }
  }
  if (quoted) {
    throw new Error(
      `Invalid --group "${group}": the member ${current.trim()} has a double quote that is never closed`,
    );
  }
  members.push(current);
  return members.filter((member) => member.trim() !== '');
}

/**
 * The first signer listed twice, or null. The server takes each person once
 * per request, so nobody can be in two groups, or in a group and outside it.
 * Compared as the server compares: a DID as written, an email address trimmed
 * and without regard to case.
 */
export function repeatedSigner(signers: ParsedSigner[]): string | null {
  const seen = new Set<string>();
  for (const signer of signers) {
    const id = signer.signerDid || signer.signerEmail?.trim().toLowerCase();
    if (!id) continue;
    if (seen.has(id)) return id;
    seen.add(id);
  }
  return null;
}

/** What `remind` says for each result the server gives. An unknown result is printed as it came. */
const REMIND_RESULT_TEXT: Record<string, string> = {
  reminded: 'reminder sent',
  not_waiting: 'not waiting to sign (signed, declined, not asked yet, or not a signer)',
  too_soon: 'not reminded: notified or reminded too recently',
  signer_limit: 'not reminded: this signer has had every reminder for this request',
  envelope_limit: 'not reminded: this request has had every reminder it gets today',
  no_email: 'not reminded: no email address on file, and a reminder is an email',
  embedded_only: 'not reminded: reached through an embedded link only, so no email is sent',
  failed: 'the reminder could not be sent',
};

/** The lines `remind` prints. `envelope`, when it could be read, turns signer ids into names. */
export function formatRemind(result: RemindResult, envelope?: Envelope): string[] {
  const lines = [
    result.reminded === 0
      ? 'No reminder was sent.'
      : `Reminded ${result.reminded} signer${result.reminded === 1 ? '' : 's'} by email.`,
  ];
  for (const entry of result.signers) {
    const signer = envelope?.signers?.find((s) => s.id === entry.signerId);
    const who = signer ? signerLabel(signer) : entry.signerId;
    lines.push(`  ${who}: ${REMIND_RESULT_TEXT[entry.result] ?? entry.result}`);
  }
  return lines.map(printable);
}

export function isPdf(bytes: Uint8Array): boolean {
  // "%PDF-" within the first kilobyte, as readers accept.
  const head = Buffer.from(bytes.subarray(0, 1024)).toString('latin1');
  return head.includes('%PDF-');
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export type FingerprintMatch = 'signed_copy' | 'original' | 'none';

/** Which of the server's two fingerprints, if either, a local file's hash equals. */
const SHA256_HEX = /^[0-9a-f]{64}$/;

/** A SHA-256 in lower-case hex, or null for anything else (absent, empty, malformed). */
function fingerprint(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const hex = value.toLowerCase();
  return SHA256_HEX.test(hex) ? hex : null;
}

export function matchFingerprint(
  localSha256: string,
  verification: { sha256Hash?: unknown; documentHash?: unknown },
): FingerprintMatch {
  // Only a well-formed hash can match: a missing or malformed fingerprint on
  // either side is never equal to anything.
  const local = fingerprint(localSha256);
  if (local === null) return 'none';
  if (fingerprint(verification.sha256Hash) === local) return 'signed_copy';
  if (fingerprint(verification.documentHash) === local) return 'original';
  return 'none';
}

const UNSAFE_NAME_CHARS = /[\u0000-\u001f\u007f<>:"|?*]/g;

/**
 * A file name that is safe to create in the current directory, from one the
 * server chose. Only the last path segment survives (either kind of
 * separator), without control characters or leading dots, at most 100
 * characters, always ending in `.pdf`. Falls back to `<id>.pdf`, or
 * `document.pdf` when the id is not a UUID either.
 */
export function safePdfName(serverName: unknown, id: string): string {
  const fallback = isUuid(id) ? `${id.toLowerCase()}.pdf` : 'document.pdf';
  if (typeof serverName !== 'string') return fallback;
  const leaf = serverName.split(/[\\/]/).pop() ?? '';
  const stem = leaf
    .replace(UNSAFE_NAME_CHARS, '')
    .replace(/\.pdf$/i, '')
    .replace(/^[.\s]+/, '')
    .replace(/[.\s]+$/, '')
    .slice(0, 96);
  // Windows opens the device, not a file, for these names whatever follows
  // the first dot: a write to `nul.pdf` succeeds and leaves nothing on disk.
  if (!stem || WINDOWS_DEVICE_NAME.test(stem.split('.')[0]!.trim())) return fallback;
  return `${stem}.pdf`;
}

const WINDOWS_DEVICE_NAME = /^(con|prn|aux|nul|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3])$/i;

/**
 * The API the public `verify` asks: the same one the other commands would
 * use. An explicit `BKEY_API_URL` (or the deprecated `BKEY_BASE_URL`) wins,
 * as it does for credentials from the environment; otherwise the default
 * human profile's API, then the default agent profile's, then production.
 */
export function publicApiUrl(sources: {
  env: { BKEY_API_URL?: string; BKEY_BASE_URL?: string };
  humanApiUrl?: string | null;
  agentApiUrl?: string | null;
  fallback: string;
}): string {
  const url =
    sources.env.BKEY_API_URL ||
    sources.env.BKEY_BASE_URL ||
    sources.humanApiUrl ||
    sources.agentApiUrl ||
    sources.fallback;
  return url.replace(/\/$/, '');
}

function signerLabel(s: {
  signerName?: string | null;
  signerEmail?: string | null;
  signerDid?: string | null;
}): string {
  const address = s.signerEmail ?? s.signerDid ?? 'unknown';
  return s.signerName ? `${s.signerName} <${address}>` : address;
}

export function formatEnvelope(envelope: Envelope): string[] {
  const lines = [
    `Envelope ${envelope.id}`,
    `  Title:   ${envelope.title}`,
    `  Status:  ${envelope.status}`,
  ];
  if (envelope.expiresAt) lines.push(`  Expires: ${envelope.expiresAt}`);
  if (envelope.completedAt) lines.push(`  Completed: ${envelope.completedAt}`);
  if (envelope.voidedAt) {
    lines.push(`  Voided:  ${envelope.voidedAt}${envelope.voidReason ? ` (${envelope.voidReason})` : ''}`);
  }
  if (envelope.signers?.length) {
    lines.push('  Signers:');
    for (const s of envelope.signers) {
      const when = s.signedAt ?? s.rejectedAt;
      const role = s.role && s.role !== 'signer' ? ` [${s.role}]` : '';
      const group = envelope.groups?.find((g) => g.id === s.groupId);
      const member = group ? ` [group: ${group.name}]` : '';
      const embedded = s.deliverBy === 'embedded' ? ' [embedded link only]' : '';
      lines.push(
        `    ${s.status.padEnd(8)} ${signerLabel(s)}${role}${member}${embedded}${when ? `  ${when}` : ''}`,
      );
    }
  }
  if (envelope.groups?.length) {
    lines.push('  Signer groups:');
    for (const g of envelope.groups) {
      const state =
        g.status === 'met'
          ? 'reached'
          : g.status === 'failed'
            ? 'can no longer be reached: this request cannot complete'
            : 'open';
      lines.push(`    ${g.name}: ${g.threshold} of ${g.size} required; ${g.signed} signed (${state})`);
    }
  }
  // Titles, names and group names are whatever the sender typed: nothing in
  // them may move the cursor, recolour the terminal or reverse the reading.
  return lines.map(printable);
}

export function formatEnvelopeRow(envelope: Envelope): string {
  return `${envelope.id}  ${envelope.status.padEnd(10)}  ${envelope.createdAt ?? ''}  ${envelope.title}`;
}

export function formatTemplateRow(template: TemplateSummary): string {
  return printable(`${template.id}  ${template.status.padEnd(8)}  ${template.createdAt ?? ''}  ${template.name}`);
}

export function formatTemplate(template: Template): string[] {
  const lines = [
    `Template ${template.id}`,
    `  Name:     ${template.name}`,
    `  Status:   ${template.status}`,
    `  Document: ${template.documentId}`,
    `  Order:    ${template.signingOrder}`,
  ];
  if (template.description) lines.push(`  Description: ${template.description}`);
  if (template.defaultExpiryDays) lines.push(`  Expires:  ${template.defaultExpiryDays} days after it is sent`);
  if (template.defaultMessage) lines.push(`  Message:  ${template.defaultMessage}`);
  lines.push('  Roles:');
  for (const role of template.roles) {
    const fields = template.fields.filter((field) => field.roleKey === role.key).length;
    const kind = role.role !== 'signer' ? ` [${role.role}]` : '';
    const step = template.signingOrder === 'sequential' ? `  step ${role.stepOrder}` : '';
    lines.push(`    ${role.key}  ${role.name}${kind}${step}  ${fields} ${fields === 1 ? 'field' : 'fields'}`);
  }
  return lines.map(printable);
}

export function formatAuditEvent(event: AuditEvent): string {
  const actor = event.actorDid ? `  ${event.actorDid}` : '';
  return `${event.createdAt}  ${event.eventType}${actor}`;
}

export function formatVerification(v: VerificationResult): string[] {
  const lines = [
    !v.verified
      ? 'NOT verified.'
      : v.groups?.length
        ? 'Verified: every signer outside a group signed, every signer group reached its threshold, and every signature checks.'
        : 'Verified: every signer signed and every signature checks.',
    `  Envelope:    ${v.signingRequestBundleId}`,
  ];
  if (v.title) lines.push(`  Title:       ${v.title}`);
  if (v.completedAt) lines.push(`  Completed:   ${v.completedAt}`);
  lines.push(`  Signed copy: sha256 ${v.sha256Hash}`);
  if (v.documentHash) lines.push(`  Original:    sha256 ${v.documentHash}`);
  for (const s of v.signers) {
    const check =
      s.signatureValid === null
        ? 'nothing to check'
        : s.signatureValid
          ? 'signature valid'
          : `signature INVALID${s.signatureFailure ? ` (${s.signatureFailure})` : ''}`;
    const group = s.group ? ` [group: ${s.group}]` : '';
    lines.push(`  ${s.status.padEnd(8)} ${signerLabel(s)} [${s.role}]${group} — ${check}`);
    // Never listed as if BKey, a mailbox or a key had identified them.
    if (s.assurance === 'embedded_sender_vouched') {
      lines.push(`           ${s.identityStatement ?? 'Identified by the sender, not by BKey'}`);
    }
  }
  for (const g of v.groups ?? []) lines.push(`  Group ${g.name}: ${g.summary}`);
  // Every string here is the sender's or a signer's: the title, the names,
  // the group names, and the sender's name inside the identity statement.
  return lines.map(printable);
}

/** What `writeFileAtomic` does to the disk. Replaced in tests. */
export interface AtomicWriteIo {
  write: (path: string, bytes: Uint8Array, options: { flag: 'wx' }) => void;
  link: (from: string, to: string) => void;
}

/**
 * Write a whole file or none of it: the bytes go to a new file in the
 * target's folder, which then takes the target's name in one step. Without
 * `force` an existing target is left as it is and the error's code is
 * `EEXIST`.
 *
 * The temporary name is short and does not grow with the target's, so a
 * target with the longest name the disk allows can still be written.
 */
export function writeFileAtomic(
  target: string,
  bytes: Uint8Array,
  force: boolean,
  io: AtomicWriteIo = { write: writeFileSync, link: linkSync },
): void {
  const temp = join(dirname(target), `.bkey-${randomBytes(4).toString('hex')}.tmp`);
  try {
    // Inside the try: a write that fails partway leaves no temporary file.
    io.write(temp, bytes, { flag: 'wx' });
    if (force) return renameSync(temp, target);
    try {
      // A link fails if the name is taken, where a rename would replace it.
      io.link(temp, target);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw error;
      // No hard links here (exFAT, FAT32, some network mounts). Make the
      // target itself, only if the name is free, and leave no part of it
      // behind if the write fails.
      try {
        io.write(target, bytes, { flag: 'wx' });
      } catch (failed) {
        if ((failed as NodeJS.ErrnoException).code !== 'EEXIST') rmSync(target, { force: true });
        throw failed;
      }
    }
  } finally {
    rmSync(temp, { force: true });
  }
}
