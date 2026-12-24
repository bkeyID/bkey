// copyright © 2026 bkey inc. all rights reserved.

import type { Finding, SignedField, SignerResult, VerifyResult } from './types.js';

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

function signerLines(signer: SignerResult): string[] {
  const who =
    signer.assurance === 'email_link'
      ? `${signer.typedName ?? 'A signer'} (signed from an email link)`
      : (signer.signerDid ?? `signer ${signer.signerId}`);
  const lines = [`  ${signer.index + 1}. ${who}: ${verdict(signer)}`];
  if (signer.detail) lines.push(`     ${signer.detail}`);
  if (signer.keyBinding === 'self_certifying') {
    lines.push('     Their own key signed; the DID is named after that key.');
  } else if (signer.keyBinding === 'resolved') {
    lines.push("     Their own key signed; the DID's document, as looked up, lists that key.");
  } else if (signer.assurance === 'email_link' && signer.status === 'valid') {
    lines.push("     BKey's signed record of the signing checks. This signer has no key of their own.");
  }
  for (const field of signer.fields) lines.push(`     ${answer(field)}`);
  return lines;
}

/**
 * A result as lines of plain text, for a terminal. The first line is the
 * overall answer; the last section is what was not checked. Control
 * characters in text from the proof (names, answers) are replaced with `?`.
 */
export function formatResult(result: VerifyResult, name = 'This PDF'): string[] {
  const lines = [`${name}: ${WORD[result.status]}${result.reason ? ` (${result.reason})` : ''}`];
  if (result.detail) lines.push(`  ${result.detail}`);
  if (result.proof) {
    lines.push(
      '',
      `Proof version ${result.proof.version}, envelope ${result.proof.envelopeId}`,
      `Document signed (SHA-256 of the original): ${result.proof.documentHash}`,
      `Original supplied: ${verdict(result.document)}`,
      '',
      'Signers:',
      ...result.signers.flatMap(signerLines),
    );
  }
  if (result.checked.length > 0) {
    lines.push('', 'Checked:', ...result.checked.map((note) => `  - ${note.text}`));
  }
  lines.push('', 'Not checked:', ...result.notChecked.map((note) => `  - ${note.text}`));
  // A name or an answer from the file must not start a new line, move the
  // cursor, recolour the terminal or reverse the reading order.
  const unsafe = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
  return lines.map((line) => line.replace(unsafe, '?'));
}

/** The process exit code for a result: 0 only when everything checked out. */
export function exitCodeFor(result: Pick<VerifyResult, 'status'>): 0 | 1 | 2 {
  return result.status === 'valid' ? 0 : result.status === 'invalid' ? 1 : 2;
}
