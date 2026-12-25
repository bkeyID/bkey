// copyright © 2026 bkey inc. all rights reserved.

import type { Finding, GroupOutcome, GroupResult, SignedField, SignerResult, VerifyResult } from './types.js';

const WORD = { valid: 'VALID', invalid: 'INVALID', unverifiable: 'UNVERIFIABLE' } as const;

function verdict(finding: Finding): string {
  return finding.reason ? `${finding.status} (${finding.reason})` : finding.status;
}

/** What a page would say for one answer: never a raw true or null. */
function answer(field: SignedField): string {
  const label = field.label ?? '(no label)';
  if (field.type === 'checkbox') return `${label}: ${field.value === true ? 'ticked' : 'not ticked'}`;
  return `${label}: ${typeof field.value === 'string' && field.value !== '' ? field.value : '(left blank)'}`;
}

/** A signer the sender vouched for: said beside their name, on every line that names them. */
const vouchedFor = (signer: SignerResult) => signer.identityStatement !== undefined;

const lowerFirst = (text: string) => text.charAt(0).toLowerCase() + text.slice(1);

/** How a signer is named in a line of text: by what was checked, never by an unsigned name. */
export function signerLabel(signer: SignerResult): string {
  return vouchedFor(signer)
    ? `${signer.typedName ?? 'A signer'} (${lowerFirst(signer.identityStatement!)})`
    : signer.assurance === 'email_link'
      ? `${signer.typedName ?? 'A signer'} (signed from an email link)`
      : (signer.signerDid ?? `signer ${signer.signerId}`);
}
const OUTCOME: Record<GroupOutcome, string> = {
  not_needed: 'not needed',
  declined: 'declined',
  did_not_sign: 'did not sign',
};

function groupLines(group: GroupResult, signers: SignerResult[]): string[] {
  const lines = [`  ${group.name}: ${group.summary}: ${verdict(group)}`];
  if (group.detail) lines.push(`     ${group.detail}`);
  const label = (id: string) => {
    const signer = signers.find((s) => s.signerId === id);
    return signer ? signerLabel(signer) : `signer ${id}`;
  };
  for (const id of group.notCounted) {
    lines.push(
      group.seatUnconfirmed.includes(id)
        ? `     Signed, not counted: ${label(id)}. Their seat is named by an email address and they signed with an account; the file cannot show the account is that address's.`
        : `     Listed as signed, not counted: ${label(id)}`,
    );
  }
  // Never among the signers: these people did not sign this document.
  for (const member of group.notSigned) {
    lines.push(`     Did not sign, as the proof says: ${member.name ?? 'an unnamed member'} (${OUTCOME[member.outcome]})`);
  }
  return lines;
}

function signerLines(signer: SignerResult, groups: GroupResult[] = []): string[] {
  const who = signerLabel(signer);
  const lines = [`  ${signer.index + 1}. ${who}: ${verdict(signer)}`];
  if (signer.detail) lines.push(`     ${signer.detail}`);
  if (signer.keyBinding === 'self_certifying') {
    lines.push('     A key signed; the DID is named after that key.');
  } else if (signer.keyBinding === 'resolved') {
    lines.push("     A key signed; the DID's document, as looked up, lists that key.");
  } else if (signer.assurance === 'email_link' && signer.status === 'valid') {
    lines.push("     BKey's signed record of the signing checks. This signer has no key of their own.");
  }
  if (vouchedFor(signer)) {
    if (signer.status === 'valid') lines.push("     BKey's signed record of the signing checks. This signer has no key of their own.");
    lines.push(
      "     The sender's own product gave this signer the link. The sender vouches for who they were; BKey did not check, and nobody showed control of a mailbox or of a key.",
    );
  }
  const group = groups.find((g) => g.groupId === signer.groupId);
  if (group) lines.push(`     One of the signer group ${group.name}: any ${group.threshold} of its ${group.size} members had to sign.`);
  for (const field of signer.fields) lines.push(`     ${answer(field)}`);
  return lines;
}

/** What a valid answer is valid for, said on the first line. */
function boundTo(result: VerifyResult): string {
  if (result.status !== 'valid') return '';
  if (result.expectedSigners) return ', signed by the DIDs you named';
  if (!result.signers.some((s) => s.keyBinding !== null)) return " by BKey's records";
  return result.signers.every((s) => s.keyBinding !== null) ? ' for these keys' : " for these keys and BKey's records";
}

const NOT_CONFIRMED = {
  keys: 'Not confirmed: that BKey issued this file, or who holds each key. Compare each DID with one the signer gave you, or pass --signer.',
  records: "No signer here holds a key: BKey's signed records, not a signature of the signer's own, say who signed. They were checked with the BKey keys supplied (with --online, fetched from the BKey API named) and rest on BKey's word. Not confirmed: that BKey issued this file.",
  named: 'Every signer is one you named, and each DID you named signed. Not confirmed: that BKey issued this file, or who holds each DID; that rests on where you got the DID.',
} as const;

/**
 * A result as lines of plain text, for a terminal. The first line is the
 * overall answer; the last section is what was not checked. Every line goes
 * through `printable`.
 */
export function formatResult(result: VerifyResult, name = 'This PDF'): string[] {
  const lines = [`${name}: ${WORD[result.status]}${result.reason ? ` (${result.reason})` : ''}${boundTo(result)}`];
  if (result.detail) lines.push(`  ${result.detail}`);
  const vouched = result.signers.filter(vouchedFor).length;
  if (vouched > 0) {
    // Under the answer itself, so "VALID" is never read without it.
    lines.push(`  ${vouched} of the ${result.signers.length} ${result.signers.length === 1 ? 'signer' : 'signers'} ${vouched === 1 ? 'was' : 'were'} identified by the sender, not by BKey.`);
  }
  // Under the answer itself, so "VALID" is never read as more than was checked.
  if (result.expectedSigners && result.status === 'valid') lines.push(`  ${NOT_CONFIRMED.named}`);
  else if (result.status === 'valid') {
    if (result.signers.some((s) => s.keyBinding !== null)) lines.push(`  ${NOT_CONFIRMED.keys}`);
    if (result.signers.some((s) => s.keyBinding === null)) lines.push(`  ${NOT_CONFIRMED.records}`);
  }
  if (result.proof) {
    lines.push(
      '',
      `Proof version ${result.proof.version}, envelope ${result.proof.envelopeId}`,
      `Document signed (SHA-256 of the original): ${result.proof.documentHash}`,
      `Original supplied: ${verdict(result.document)}`,
      '',
      'Signers:',
      ...result.signers.flatMap((signer) => signerLines(signer, result.groups)),
    );
    if (result.groups) {
      lines.push('', 'Signer groups:', ...result.groups.flatMap((group) => groupLines(group, result.signers)));
    }
  }
  if (result.checked.length > 0) {
    lines.push('', 'Checked:', ...result.checked.map((note) => `  - ${note.text}`));
  }
  lines.push('', 'Not checked:', ...result.notChecked.map((note) => `  - ${note.text}`));
  return lines.map(printable);
}

/**
 * Characters that change what a terminal shows without being seen: every
 * control character (Cc), every format character (Cf: the bidi marks,
 * embeddings, overrides and isolates, zero-width characters, the byte order
 * mark), line and paragraph separators, and halves of a surrogate pair.
 */
const UNSEEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu;

/**
 * One line for a terminal. A name, an answer or a DID from the file must not
 * start a new line, move the cursor, recolour the terminal or reverse the
 * reading order: each such character becomes `?`.
 */
export function printable(line: string): string {
  return line.replace(UNSEEN, '?');
}

/**
 * JSON for a terminal or a log: on one line, or indented when `indent` is
 * given. The same characters are written
 * as `\uXXXX` escapes instead, so the JSON still says exactly what the
 * result holds and nothing in it acts on the screen.
 */
export function jsonLine(value: unknown, indent?: number): string {
  // JSON.stringify already escapes a line feed inside a string: one that is
  // still there is the indentation, and stays.
  return JSON.stringify(value, null, indent).replace(UNSEEN, (char) =>
    char === '\n'
      ? char
      : Array.from({ length: char.length }, (_, i) => `\\u${char.charCodeAt(i).toString(16).padStart(4, '0')}`).join(''),
  );
}

/** The process exit code for a result: 0 only when everything checked out. */
export function exitCodeFor(result: Pick<VerifyResult, 'status'>): 0 | 1 | 2 {
  return result.status === 'valid' ? 0 : result.status === 'invalid' ? 1 : 2;
}
