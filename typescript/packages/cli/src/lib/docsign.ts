// copyright © 2025-2026 bkey inc. all rights reserved.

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
export function matchFingerprint(
  localSha256: string,
  verification: Pick<VerificationResult, 'sha256Hash' | 'documentHash'>,
): FingerprintMatch {
  const local = localSha256.toLowerCase();
  if (verification.sha256Hash?.toLowerCase() === local) return 'signed_copy';
  if (verification.documentHash?.toLowerCase() === local) return 'original';
  return 'none';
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
      lines.push(`    ${s.status.padEnd(8)} ${signerLabel(s)}${role}${when ? `  ${when}` : ''}`);
    }
  }
  return lines;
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
    v.verified ? 'Verified: every signer signed and every signature checks.' : 'NOT verified.',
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
    lines.push(`  ${s.status.padEnd(8)} ${signerLabel(s)} [${s.role}] — ${check}`);
  }
  return lines;
}
