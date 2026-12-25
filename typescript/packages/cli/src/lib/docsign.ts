// copyright © 2025-2026 bkey inc. all rights reserved.

import { printable } from '@bkey/doc-verify';
import { createHash } from 'node:crypto';
import type { AuditEvent, Envelope, SignerShorthand, VerificationResult } from '@bkey/sdk';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUuid(value: string): boolean {
  return UUID.test(value);
}

/**
 * Parse one `--signer` value: an email address, a DID, or either of them with
 * a display name in front — `"Alex Doe <alex@example.com>"`.
 */
export function parseSigner(raw: string): Exclude<SignerShorthand, string> {
  const value = raw.trim();
  const named = /^(.*)<([^<>]+)>$/.exec(value);
  const address = (named ? named[2]! : value).trim();
  const name = named ? named[1]!.trim().replace(/^"(.*)"$/, '$1').trim() : '';
  if (!address) throw new Error(`Invalid --signer "${raw}": expected an email address or a DID`);

  const who = address.startsWith('did:')
    ? { signerDid: address }
    : /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)
      ? { signerEmail: address }
      : null;
  if (!who) throw new Error(`Invalid --signer "${raw}": expected an email address or a DID`);
  return name ? { ...who, signerName: name } : who;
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
