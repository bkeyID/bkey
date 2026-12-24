// copyright © 2026 bkey inc. all rights reserved.

import { base64Bytes, sha256Hex, utf8Bytes, utf8Text } from './bytes.js';

/** Protected-header `typ` of BKey's record of an email-link signing. */
export const GUEST_ATTESTATION_TYP = 'bkey-docsign-guest+jws';

/**
 * Protected-header `typ` of BKey's record of a signing through an embedded
 * link: one the sender's own product showed the signer. A `typ` of its own,
 * so that such a record can never be checked as an email-link one.
 */
export const EMBEDDED_ATTESTATION_TYP = 'bkey-docsign-embedded+jws';

/**
 * How a signer with no key was reached, as BKey's record says it.
 * `email_link`: the link went to their address, so someone with access to
 * that mailbox signed. `embedded_sender_vouched`: the sender's product handed
 * them the link; the sender vouches for who they were and BKey did not check.
 */
export type AttestationMethod = 'email_link' | 'embedded_sender_vouched';

const TYP_OF_METHOD: Record<AttestationMethod, string> = {
  email_link: GUEST_ATTESTATION_TYP,
  embedded_sender_vouched: EMBEDDED_ATTESTATION_TYP,
};

/** A public key from BKey's published key set (a JWKS `keys` entry). */
export interface ServerKey {
  kty: string;
  kid?: string;
  n?: string;
  e?: string;
  [member: string]: unknown;
}

export type AttestationCheck =
  | { ok: true; payload: Record<string, unknown> }
  | {
      ok: false;
      /**
       * `key_not_found`: no key given has the record's `kid`. `key_unusable`:
       * keys have it, but none could be used to check anything (not an RSA
       * key of 2048 bits or more, or this runtime could not load it).
       * Neither is a verdict on the record.
       */
      failure: 'bad_attestation' | 'attestation_mismatch' | 'key_not_found' | 'key_unusable';
    };

const record = (value: unknown): Record<string, unknown> | null =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;

function jsonPart(part: string): Record<string, unknown> | null {
  const bytes = /^[A-Za-z0-9_-]*$/.test(part) ? base64Bytes(part) : null;
  const text = bytes ? utf8Text(bytes) : null;
  if (text === null) return null;
  try {
    return record(JSON.parse(text));
  } catch {
    return null;
  }
}

/**
 * Check BKey's signed record that someone with no key signed from a link: a
 * compact JWS, RS256, signed with a key from BKey's published key set. Then
 * check that it names this envelope, this signer entry and this document.
 * The rule is the server's (bkey-id-backend src/modules/doc-signing/guest.ts
 * `checkGuestAttestation`).
 *
 * `method` is the kind of record the proof entry says it holds (an email
 * link when absent). The record must be of that kind twice over: by its
 * `typ` (`bkey-docsign-guest+jws` or `bkey-docsign-embedded+jws`) and by the
 * `method` in its payload. Neither kind passes as the other. A record of an
 * embedded signing must also name who vouches: a non-empty `vouchedBy`.
 *
 * `keys` must come from somewhere you trust to be BKey. The proof names a
 * URL for them; that URL is part of the file being checked and is never
 * used here.
 */
export async function checkGuestAttestation(input: {
  jws: unknown;
  keys: readonly ServerKey[];
  envelopeId: string;
  signerId: string;
  documentHash: string;
  /** The address in the proof entry, if it has one: the record must name it. */
  signerEmail?: unknown;
  /** The kind of record the entry says it holds. Absent: an email link. */
  method?: AttestationMethod;
}): Promise<AttestationCheck> {
  const method = input.method ?? 'email_link';
  const bad: AttestationCheck = { ok: false, failure: 'bad_attestation' };
  if (typeof input.jws !== 'string') return bad;
  const parts = input.jws.split('.');
  if (parts.length !== 3) return bad;
  const [head, body, tail] = parts as [string, string, string];
  const header = jsonPart(head);
  if (
    !header ||
    header.alg !== 'RS256' ||
    header.typ !== TYP_OF_METHOD[method] ||
    typeof header.kid !== 'string' ||
    header.kid === '' ||
    header.crit !== undefined
  ) {
    return bad;
  }
  const signature = /^[A-Za-z0-9_-]+$/.test(tail) ? base64Bytes(tail) : null;
  const payload = jsonPart(body);
  if (!signature || !payload) return bad;

  // Every key with the record's `kid` is tried: a key set can hold an old
  // and a new key under one id, and which comes first must not decide.
  const candidates = input.keys.filter((k) => record(k)?.kid === header.kid);
  if (candidates.length === 0) return { ok: false, failure: 'key_not_found' };
  const algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
  const signed = utf8Bytes(`${head}.${body}`);
  let verified = false;
  let refusedByAKey = false;
  for (const key of candidates) {
    const modulus = typeof key.n === 'string' ? base64Bytes(key.n) : null;
    // 2048 bits at least, as the server's own JWS library requires.
    if (key.kty !== 'RSA' || typeof key.e !== 'string' || !modulus || modulus.length < 256) continue;
    let answer: boolean;
    try {
      const publicKey = await crypto.subtle.importKey(
        'jwk',
        { kty: 'RSA', n: key.n, e: key.e, alg: 'RS256', ext: true },
        algorithm,
        false,
        ['verify'],
      );
      answer = await crypto.subtle.verify(algorithm, publicKey, signature.slice(), signed.slice());
    } catch {
      // No WebCrypto here (a page not served over HTTPS has none), or a key
      // it will not load: nothing was checked with this key.
      continue;
    }
    if (answer) {
      verified = true;
      break;
    }
    refusedByAKey = true;
  }
  if (!verified) return refusedByAKey ? bad : { ok: false, failure: 'key_unusable' };
  // As the server does, an empty address is no address: it is not compared.
  const email = typeof input.signerEmail === 'string' && input.signerEmail !== '' ? input.signerEmail : null;
  if (
    payload.signingRequestBundleId !== input.envelopeId ||
    payload.signerId !== input.signerId ||
    payload.documentHash !== input.documentHash ||
    payload.method !== method ||
    (method === 'embedded_sender_vouched' &&
      (typeof payload.vouchedBy !== 'string' || payload.vouchedBy === '')) ||
    typeof payload.signerEmailSha256 !== 'string' ||
    (email !== null &&
      payload.signerEmailSha256 !== sha256Hex(utf8Bytes(email.trim().toLowerCase()))) ||
    typeof payload.typedName !== 'string' ||
    typeof payload.signedAt !== 'string'
  ) {
    return { ok: false, failure: 'attestation_mismatch' };
  }
  return { ok: true, payload };
}
