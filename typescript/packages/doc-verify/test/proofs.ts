// copyright © 2026 bkey inc. all rights reserved.

// Builds proofs the way the BKey server does, for the tests. The text a
// signer signs and the request payload follow bkey-id-backend
// src/modules/signing/message.ts `buildSigningMessage` and
// src/modules/doc-signing/fields.ts `buildDocSigningRequestPayload`; the
// proof follows pdf.service.ts `SignatureProof`. The signatures are real:
// made with node:crypto (test/keys.ts).

import { createHash } from 'node:crypto';
import type { FieldValue } from '../src/fields.js';
import { ed25519Key, type TestKey } from './keys.js';

export const ENVELOPE_ID = '33333333-3333-4333-8333-333333333333';

export const sha256 = (bytes: Uint8Array | string) =>
  createHash('sha256').update(bytes).digest('hex');

/** The canonical JSON the server hashes, written independently of src/canonical.ts. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(object[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

export function signingMessage(p: {
  targetDid: string;
  payloadHash: string;
  displayText?: string;
  transactionType?: string;
  requesterName?: string;
}): string {
  return [
    `${p.requesterName ?? 'Owner'} requests your signature:`,
    p.targetDid,
    '',
    p.displayText ?? 'Sign document: Lease',
    '',
    `Transaction: ${p.transactionType ?? 'doc_signing'}`,
    `Requester: ${p.requesterName ?? 'Owner'}`,
    `Challenge: ${'c'.repeat(64)}`,
    `Payload Hash: ${p.payloadHash}`,
    'Issued At: 2026-12-22T17:00:00.000Z',
    'Expiration Time: 2027-01-21T17:00:00.000Z',
  ].join('\n');
}

export interface TestField {
  id: string;
  type: string;
  label: string | null;
  value: FieldValue | string;
  required?: boolean;
  page?: number;
  x?: number;
  y?: number;
}

export interface SignerSpec {
  key?: TestKey;
  /** Defaults to the DID named after the key. */
  did?: string;
  signerId?: string;
  envelopeId?: string;
  documentHash: string;
  transactionType?: string;
  /** Field values, their salt and their hash: all three or none. */
  fields?: TestField[];
  salt?: string;
  fieldValuesHash?: string;
  /** A member of a signer group: what their request says of the group (`quorumOf` in the server's quorum.ts). */
  quorum?: Record<string, unknown>;
}

export type Entry = Record<string, unknown> & {
  payload: Record<string, unknown>;
  signedMessage: string;
  signatureValue: string;
  publicKeyMultibase: string;
  signerDid: string;
};

/** One signer's proof entry, signed with a real key. */
export function signerEntry(spec: SignerSpec): Entry {
  const key = spec.key ?? ed25519Key();
  const did = spec.did ?? `did:bkey:${key.publicKeyMultibase}`;
  const fields = spec.fields;
  const payload: Record<string, unknown> = {
    signingRequestBundleId: spec.envelopeId ?? ENVELOPE_ID,
    envelopeTitle: 'Lease',
    documentHash: spec.documentHash,
    documentFilename: 'lease.pdf',
    signerName: 'Anna',
    senderName: 'Owner',
    filename: 'lease.pdf',
    ...(spec.quorum ? { quorum: spec.quorum } : {}),
    placements: [{ pageNumber: 1, x: 0.1, y: 0.8, width: 0.3, height: 0.08, type: 'signature' }],
    ...(fields
      ? {
          fields: [...fields]
            .sort((a, b) => (a.id < b.id ? -1 : 1))
            .map((f) => ({
              id: f.id,
              type: f.type,
              label: f.label,
              required: f.required ?? false,
              pageNumber: f.page ?? 1,
              x: f.x ?? 0.1,
              y: f.y ?? 0.1,
              width: 0.3,
              height: 0.04,
            })),
          fieldValuesHash: spec.fieldValuesHash,
        }
      : {}),
  };
  const signedMessage = signingMessage({
    targetDid: did,
    payloadHash: sha256(canonical(payload)),
    transactionType: spec.transactionType,
  });
  return {
    assurance: 'device_key',
    signerId: spec.signerId ?? 'aaaaaaaa-0000-4000-8000-000000000001',
    signerDid: did,
    verificationMethod: `${did}#key-0`,
    signatureType: 'Ed25519Signature2020',
    signatureValue: key.sign(signedMessage),
    signedMessage,
    payload,
    publicKeyMultibase: key.publicKeyMultibase,
    signedAt: '2026-12-22T17:05:00.000Z',
    ...(fields
      ? {
          fieldValuesHash: spec.fieldValuesHash,
          fieldValuesSalt: spec.salt,
          fields: [...fields]
            .sort((a, b) => (a.id < b.id ? -1 : 1))
            .map((f) => ({
              id: f.id,
              type: f.type,
              label: f.label,
              value: f.value,
              page: f.page ?? 1,
              x: f.x ?? 0.1,
              y: f.y ?? 0.1,
              w: 0.3,
              h: 0.04,
            })),
        }
      : {}),
  };
}

/** Sign a changed entry again with `key`: what a forger with their own key can do. */
export function resign(entry: Entry, key: TestKey, change: (payload: Record<string, unknown>) => void): Entry {
  const payload = structuredClone(entry.payload);
  change(payload);
  const signedMessage = signingMessage({ targetDid: entry.signerDid, payloadHash: sha256(canonical(payload)) });
  return {
    ...entry,
    payload,
    signedMessage,
    signatureValue: key.sign(signedMessage),
    publicKeyMultibase: key.publicKeyMultibase,
  };
}

/** A whole proof, as the server writes it. */
export function proofOf(
  documentHash: string,
  signers: Record<string, unknown>[],
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    type: 'BKeySignProof',
    version: signers.some((s) => s?.fields !== undefined) ? 3 : 2,
    documentHash,
    signingRequestBundleId: ENVELOPE_ID,
    created: '2026-12-22T17:06:00.000Z',
    verificationUrl: `https://bkey.id/verify/doc/${ENVELOPE_ID}`,
    signers,
    signatures: signers.map((s) => ({
      assurance: s?.assurance,
      signerDid: s?.signerDid,
      verificationMethod: s?.verificationMethod,
      signatureType: s?.signatureType,
      signatureValue: s?.signatureValue,
      signedAt: s?.signedAt,
      placement: { page: 1, x: 0.1, y: 0.8, w: 0.3, h: 0.08 },
    })),
    ...overrides,
  };
}

export interface Seat {
  signerId: string;
  kind: 'did' | 'email';
  value: string;
}

/**
 * The hash of a group's members as the server makes it (quorum.ts
 * `membersHashOf`), written independently of src/groups.ts: the domain line,
 * the group id and one line per member, joined with line feeds. Hashes
 * whatever it is given, in the order given: a test may want a list the
 * verifier must refuse.
 */
export function membersHash(groupId: string, members: Seat[]): string {
  const text = ['bkey-docsign-quorum-members-v1', groupId, ...members.map((m) => `${m.signerId} ${m.kind} ${m.value}`)].join('\n');
  return `sha256:${sha256(text)}`;
}
