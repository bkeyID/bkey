// copyright © 2026 bkey inc. all rights reserved.

/**
 * Checks the proof in a BKey-signed PDF.
 *
 * The rules are the BKey server's and the bkey.id check page's, ported:
 *
 * - one signer: bkey-id-backend src/modules/doc-signing/verify.ts
 *   `checkProofSigner` and `proofFieldValuesHold`
 * - the proof as a whole, and its field values: bkey-landing
 *   src/lib/document-proof.ts `checkProofFields`
 *
 * Where the two differ, the stricter answer is given here. What neither of
 * them does, and this does: tie the signer's key to the signer's DID without
 * taking BKey's word for it.
 */

import { checkGuestAttestation } from './attestation.js';
import { base64Bytes, sha256Hex, utf8Bytes } from './bytes.js';
import { canonicalSha256Hex } from './canonical.js';
import { extractProof } from './extract.js';
import { FIELD_TYPES, fieldValuesHash, type FieldType, type HashedField } from './fields.js';
import { verifyTextSignature } from './keys.js';
import type {
  CheckNote,
  Finding,
  ReasonCode,
  SignedField,
  SignerResult,
  Status,
  VerifyOptions,
  VerifyResult,
} from './types.js';

const TRANSACTION_TYPE = 'doc_signing';
const MAX_SIGNERS = 1000;
const SHA256_HEX = /^[0-9a-f]{64}$/;

type Json = Record<string, unknown>;

const record = (value: unknown): Json | null =>
  typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Json) : null;
const text = (value: unknown): string | null => (typeof value === 'string' ? value : null);
const isFieldType = (type: unknown): type is FieldType =>
  (FIELD_TYPES as readonly unknown[]).includes(type);

const valid: Finding = { status: 'valid' };
const finding = (status: Status, reason: ReasonCode, detail: string): Finding => ({
  status,
  reason,
  detail,
});

const ALWAYS_NOT_CHECKED: CheckNote[] = [
  {
    code: 'pdf_seal',
    text: "Any certificate signature on the PDF file itself (a PAdES seal). This package does not read it.",
  },
  {
    code: 'signer_identity',
    text: 'Who a signer is. A valid signature shows that the holder of a key signed; nothing in the proof ties that key to a legal name.',
  },
  {
    code: 'everyone_signed',
    text: 'Whether everyone who was asked to sign did. The proof lists the people who signed, not the people who were asked.',
  },
  {
    code: 'signing_time',
    text: 'When each signature was made. The times in the proof are the server\'s word; the signed text carries only when the request was issued and when it expires.',
  },
  {
    code: 'stamps',
    text: 'The stamps drawn on the pages, and the proof\'s per-stamp "signatures" list.',
  },
];

/**
 * Whether the field values an entry shows are the ones its signer signed.
 * `signedHash` is the `fieldValuesHash` in the signed payload; `payloadFields`
 * is the `fields` list the same payload names. BKey's record of an email-link
 * signing names the fields only through the hash: `payloadFields` is then
 * undefined and that comparison is skipped.
 *
 * A signer who signed no hash must show no fields, hash or salt. One who
 * signed a hash must show the salt and fields that hash to it, and the fields
 * must be exactly the ones the payload names, with every required one filled.
 */
function fieldValuesHold(
  entry: Json,
  signedHash: unknown,
  payloadFields: unknown,
): SignedField[] | null {
  const named = Array.isArray(payloadFields) ? (payloadFields as unknown[]) : [];
  const listed = Array.isArray(entry.fields) ? (entry.fields as unknown[]) : [];
  if (signedHash === undefined || signedHash === null) {
    // Nothing about values was signed: the entry must not have the members
    // at all, not even an empty or malformed `fields`.
    const none =
      named.length === 0 &&
      entry.fields === undefined &&
      entry.fieldValuesHash === undefined &&
      entry.fieldValuesSalt === undefined;
    return none ? [] : null;
  }
  const salt = text(entry.fieldValuesSalt);
  if (
    typeof signedHash !== 'string' ||
    typeof entry.signerId !== 'string' ||
    !salt ||
    entry.fieldValuesHash !== signedHash ||
    !Array.isArray(entry.fields)
  ) {
    return null;
  }
  const fields: (SignedField & { at: number[] })[] = [];
  for (const raw of listed) {
    const field = record(raw);
    if (!field) return null;
    const { id, type, label, value } = field;
    if (
      typeof id !== 'string' ||
      !isFieldType(type) ||
      !(label === null || typeof label === 'string') ||
      // A checkbox is true, false or blank; a text box is text or blank.
      !(value === null || typeof value === (type === 'checkbox' ? 'boolean' : 'string'))
    ) {
      return null;
    }
    fields.push({
      id,
      type,
      label,
      value: value as SignedField['value'],
      truncated: field.truncated === true,
      at: [field.page, field.y, field.x].map((n) =>
        typeof n === 'number' && Number.isFinite(n) ? n : 0,
      ),
    });
  }
  if (new Set(fields.map((f) => f.id)).size !== fields.length) return null;
  let hash: string;
  try {
    const hashed: HashedField[] = fields.map(({ id, type, label, value }) => ({ id, type, label, value }));
    hash = fieldValuesHash({ signerId: entry.signerId, salt, fields: hashed });
  } catch {
    return null;
  }
  if (hash !== signedHash) return null;
  const inOrder = () =>
    fields
      .sort((a, b) => a.at[0]! - b.at[0]! || a.at[1]! - b.at[1]! || a.at[2]! - b.at[2]!)
      .map(({ at: _at, ...field }) => field);
  if (payloadFields === undefined) return inOrder();

  // The same fields as the signed request named, each as it named it.
  if (named.length !== fields.length) return null;
  const byId = new Map(fields.map((f) => [f.id, f]));
  for (const raw of named) {
    const want = record(raw);
    if (!want) return null;
    const got = typeof want.id === 'string' ? byId.get(want.id) : undefined;
    if (!got || got.type !== want.type || got.label !== (want.label ?? null)) return null;
    if (want.required === true && (got.type === 'checkbox' ? got.value !== true : !got.value)) {
      return null;
    }
  }
  return inOrder();
}

/** The part of a DID after `did:bkey:` or `did:key:`: the key it is named after. */
function keyNamedBy(did: string): string | null {
  for (const prefix of ['did:bkey:', 'did:key:']) {
    if (did.startsWith(prefix)) return did.slice(prefix.length);
  }
  return null;
}

/** Tie a signer's key to their DID, offline if the DID is named after the key. */
async function bindKey(
  did: string,
  verificationMethod: string,
  publicKeyMultibase: string,
  options: VerifyOptions,
): Promise<{ how: 'self_certifying' | 'resolved' } | Finding> {
  if (keyNamedBy(did) === publicKeyMultibase) return { how: 'self_certifying' };
  if (!options.resolveDid) {
    return finding(
      'unverifiable',
      'did_resolution_required',
      `The signature is valid for the key in the proof, but ${did} is not named after that key, so whether the key belongs to it can only be answered by looking the DID up. No resolveDid was given.`,
    );
  }
  let document: unknown;
  try {
    document = await options.resolveDid(did);
  } catch (err) {
    const why = err instanceof Error ? err.message.slice(0, 200) : 'unknown error';
    return finding('unverifiable', 'did_resolution_failed', `Looking up ${did} failed: ${why}`);
  }
  if (document === null || document === undefined) {
    return finding('unverifiable', 'did_not_found', `No DID document was found for ${did}.`);
  }
  const doc = record(document);
  if (!doc || doc.id !== did) {
    return finding(
      'unverifiable',
      'did_resolution_failed',
      `What was returned for ${did} is not that DID's document.`,
    );
  }
  const methods = Array.isArray(doc.verificationMethod) ? (doc.verificationMethod as unknown[]) : [];
  const assertion = Array.isArray(doc.assertionMethod) ? (doc.assertionMethod as unknown[]) : [];
  const listed = methods.some((raw) => {
    const method = record(raw);
    return (
      method !== null &&
      method.id === verificationMethod &&
      method.publicKeyMultibase === publicKeyMultibase &&
      (method.revokedAt === undefined || method.revokedAt === null)
    );
  });
  if (!listed || !assertion.includes(verificationMethod)) {
    return finding(
      'unverifiable',
      'key_not_listed',
      `The DID document of ${did} does not list this key for signing today. A signer who has replaced their key or closed their account since signing reads this way; so would a proof naming a key that was never theirs.`,
    );
  }
  return { how: 'resolved' };
}

/**
 * One signer who signed with their own key: the signature, the signed text,
 * the payload the text names by hash, and the envelope and document the
 * payload names.
 */
function checkDeviceKeySigner(
  proof: { envelopeId: string; documentHash: string },
  entry: Json,
): { finding: Finding; fields: SignedField[] } {
  const fail = (status: Status, reason: ReasonCode, detail: string) => ({
    finding: finding(status, reason, detail),
    fields: [],
  });
  const { signerDid, verificationMethod, signatureValue, signedMessage, publicKeyMultibase } = entry;
  if (
    typeof signerDid !== 'string' ||
    typeof verificationMethod !== 'string' ||
    typeof signatureValue !== 'string' ||
    typeof signedMessage !== 'string'
  ) {
    return fail('invalid', 'no_signature', 'The proof holds no signature for this signer.');
  }
  if (typeof publicKeyMultibase !== 'string') {
    return fail(
      'unverifiable',
      'key_not_in_proof',
      'The proof holds no public key for this signer, so the signature cannot be checked from the file.',
    );
  }
  const lines = signedMessage.split('\n');
  if (
    lines[1] !== signerDid ||
    !lines.includes(`Transaction: ${TRANSACTION_TYPE}`) ||
    !verificationMethod.startsWith(`${signerDid}#`)
  ) {
    return fail(
      'invalid',
      'request_mismatch',
      'The signed text is not a document signing request addressed to this signer.',
    );
  }
  const payload = record(entry.payload) ?? {};
  let payloadHash: string | null = null;
  try {
    payloadHash = canonicalSha256Hex(payload);
  } catch {
    payloadHash = null;
  }
  if (
    payloadHash === null ||
    !lines.includes(`Payload Hash: ${payloadHash}`) ||
    payload.signingRequestBundleId !== proof.envelopeId ||
    payload.documentHash !== proof.documentHash
  ) {
    return fail(
      'invalid',
      'payload_mismatch',
      'The signed text does not name the request shown in the proof, or that request names another envelope or another document.',
    );
  }
  const signature = base64Bytes(signatureValue);
  if (!signature || !verifyTextSignature(utf8Bytes(signedMessage), signature, publicKeyMultibase)) {
    return fail(
      'invalid',
      'bad_signature',
      'The signature does not verify over the signed text with the key in the proof.',
    );
  }
  const fields = fieldValuesHold(entry, payload.fieldValuesHash, payload.fields ?? []);
  if (!fields) {
    return fail(
      'invalid',
      'field_values_mismatch',
      'The answers shown for this signer are not the ones they signed.',
    );
  }
  return { finding: valid, fields };
}

async function checkSigner(
  proof: { envelopeId: string; documentHash: string },
  entry: Json,
  index: number,
  options: VerifyOptions,
): Promise<SignerResult> {
  const base = {
    index,
    signerId: entry.signerId as string,
    assurance: text(entry.assurance),
    signerDid: text(entry.signerDid),
    verificationMethod: text(entry.verificationMethod),
    signedAt: text(entry.signedAt),
    typedName: null,
    keyBinding: null,
    fields: [],
  } satisfies Partial<SignerResult>;

  if (entry.assurance === 'email_link') {
    if (!options.serverKeys) {
      return {
        ...base,
        ...finding(
          'unverifiable',
          'server_key_required',
          "This signer signed from a link sent to their email address and holds no key. What stands in for their signature is BKey's own signed record, which can only be checked with BKey's published key. No serverKeys were given.",
        ),
      };
    }
    const attested = await checkGuestAttestation({
      jws: entry.attestationJws,
      keys: options.serverKeys,
      envelopeId: proof.envelopeId,
      signerId: base.signerId,
      documentHash: proof.documentHash,
      signerEmail: entry.signerEmail,
    });
    if (!attested.ok) {
      const explained: Record<typeof attested.failure, Finding> = {
        key_not_found: finding('unverifiable', 'server_key_not_found', "BKey's record of this signing was signed with a key that is not among the serverKeys given."),
        bad_attestation: finding('invalid', 'bad_attestation', "BKey's record of this signing is missing, or its signature does not verify."),
        attestation_mismatch: finding('invalid', 'attestation_mismatch', "BKey's record of this signing names another envelope, signer or document."),
      };
      return { ...base, ...explained[attested.failure] };
    }
    const fields = fieldValuesHold(entry, attested.payload.fieldValuesHash, undefined);
    if (!fields) {
      return {
        ...base,
        ...finding('invalid', 'field_values_mismatch', 'The answers shown for this signer are not the ones in the record of their signing.'),
      };
    }
    return { ...base, status: 'valid', typedName: attested.payload.typedName as string, fields };
  }
  // An entry with no `assurance` is from before email-link signing existed:
  // every signer then signed with their own key.
  if (entry.assurance !== 'device_key' && entry.assurance !== undefined) {
    return {
      ...base,
      ...finding('unverifiable', 'assurance_unknown', 'This signer signed in a way this package does not know.'),
    };
  }
  const checked = checkDeviceKeySigner(proof, entry);
  if (checked.finding.status !== 'valid') return { ...base, ...checked.finding };
  const bound = await bindKey(
    entry.signerDid as string,
    entry.verificationMethod as string,
    entry.publicKeyMultibase as string,
    options,
  );
  if ('status' in bound) return { ...base, ...bound };
  return { ...base, status: 'valid', keyBinding: bound.how, fields: checked.fields };
}

/** The result for a file or proof that could not be checked at all. */
export function failed(status: Status, reason: ReasonCode, detail: string): VerifyResult {
  return {
    status,
    reason,
    detail,
    proof: null,
    document: finding('unverifiable', reason, 'Not reached: the proof could not be checked.'),
    signers: [],
    checked: [],
    notChecked: [
      { code: 'everything', text: 'Nothing was checked: the proof could not be read or is not one this package knows.' },
    ],
  };
}

/**
 * Check a proof that was already read out of a PDF (see `extractProof`).
 * `verifyPdf` is the usual way in. Never throws for anything in the proof.
 */
export async function verifyProof(proof: unknown, options: VerifyOptions = {}): Promise<VerifyResult> {
  const p = record(proof);
  if (!p || p.type !== 'BKeySignProof') {
    return failed('invalid', 'proof_malformed', 'The attached file is not a BKey signing proof.');
  }
  if (p.version !== 2 && p.version !== 3) {
    return failed(
      'unverifiable',
      'proof_version_unsupported',
      p.version === undefined
        ? 'The proof has no version. Proofs from before version 2 hold no signature that can be checked from the file.'
        : `The proof is version ${JSON.stringify(p.version)}; this package knows versions 2 and 3.`,
    );
  }
  const envelopeId = text(p.signingRequestBundleId);
  const documentHash = text(p.documentHash);
  if (!envelopeId || !documentHash || !SHA256_HEX.test(documentHash) || !Array.isArray(p.signers) || p.signers.length === 0) {
    return failed('invalid', 'proof_malformed', 'The proof does not name an envelope, a document hash and at least one signer.');
  }
  if (p.signers.length > MAX_SIGNERS) {
    return failed('unverifiable', 'proof_limits_exceeded', `The proof lists more than ${MAX_SIGNERS} signers.`);
  }
  const entries: Json[] = [];
  const ids = new Set<string>();
  let withFields = 0;
  let unknownFieldType = false;
  for (const raw of p.signers as unknown[]) {
    const entry = record(raw);
    if (!entry || typeof entry.signerId !== 'string') {
      return failed('invalid', 'proof_malformed', 'A signer entry in the proof has no signerId.');
    }
    if (ids.has(entry.signerId)) {
      return failed('invalid', 'signer_duplicate', 'Two signer entries in the proof have the same signerId.');
    }
    ids.add(entry.signerId);
    entries.push(entry);
    if (entry.fieldValuesHash !== undefined || entry.fieldValuesSalt !== undefined || entry.fields !== undefined) {
      withFields += 1;
    }
    if (Array.isArray(entry.fields)) {
      for (const field of entry.fields as unknown[]) {
        const type = record(field)?.type;
        if (typeof type === 'string' && !isFieldType(type)) unknownFieldType = true;
      }
    }
  }
  // Version 2 never carries answers; version 3 always does. A proof that
  // says otherwise is not one whose answers anybody checked.
  if (p.version === 2 && withFields > 0) {
    return failed('unverifiable', 'proof_fields_unexpected', 'The proof says version 2 but carries field values, which only version 3 does.');
  }
  if (p.version === 3 && withFields === 0) {
    return failed('invalid', 'proof_fields_missing', 'The proof says version 3 but no signer in it has field values.');
  }
  if (unknownFieldType) {
    return failed('unverifiable', 'field_type_unknown', 'The proof has a field of a kind this package does not know, so it cannot say what was signed.');
  }

  const named = { envelopeId, documentHash };
  const notChecked: CheckNote[] = [];
  let document: Finding;
  if (options.original === undefined) {
    document = finding(
      'unverifiable',
      'original_not_supplied',
      'The signers signed the SHA-256 of the document as it was before signing. The signed PDF does not contain that file, so without it nothing ties what this PDF shows to what was signed.',
    );
    notChecked.push({
      code: 'pdf_content',
      text: 'That this PDF shows the document the signers signed. Supply the original (the file sent out for signature) to check its hash against the proof.',
    });
  } else {
    const original = options.original instanceof ArrayBuffer ? new Uint8Array(options.original) : options.original;
    const matches = original instanceof Uint8Array && sha256Hex(original) === documentHash;
    document = matches
      ? valid
      : finding('invalid', 'document_hash_mismatch', 'The original supplied is not the document the proof names: its SHA-256 differs.');
    notChecked.push({
      code: 'pdf_content',
      text: 'That the pages of the signed PDF are the original with stamps added and nothing else changed. The original you supplied was checked against the proof; the signed PDF\'s pages were not compared with it.',
    });
  }

  const signers: SignerResult[] = [];
  for (const [index, entry] of entries.entries()) {
    signers.push(await checkSigner(named, entry, index, options));
  }

  const all: Finding[] = [...signers, document];
  const worst =
    all.find((f) => f.status === 'invalid') ?? all.find((f) => f.status === 'unverifiable') ?? valid;

  const checked: CheckNote[] = [
    { code: 'proof_read', text: 'The proof was read out of the PDF and is a version this package knows.' },
    {
      code: 'signatures',
      text: 'For each signer with a key: the signature over the signed text, that the text names the request by hash, and that the request names this envelope and document hash.',
    },
    {
      code: 'key_belongs_to_did',
      text: "For each such signer: whether the key is the one their DID is named after or, failing that, is listed in the DID document a resolveDid you passed returned. Each signer's keyBinding says which; null means neither.",
    },
  ];
  if (p.version === 3) {
    checked.push({ code: 'field_values', text: 'That the answers shown for each signer hash, with their salt, to the hash that signer signed.' });
  }
  if (options.original !== undefined) {
    checked.push({ code: 'original_hash', text: "That the original supplied has the SHA-256 the proof and every signer's request name." });
  }
  if (signers.some((s) => s.assurance === 'email_link' && s.status === 'valid')) {
    checked.push({
      code: 'server_attestation',
      text: "For each signer who signed from an email link: BKey's signed record of it, with the serverKeys given, and that it names this envelope, signer entry and document hash.",
    });
    notChecked.push({
      code: 'email_link_signer',
      text: "Anything of an email-link signer's own. They hold no key: \"valid\" for them means BKey's record says someone with access to that mailbox typed that name and agreed. It rests on BKey's word and on the serverKeys you supplied.",
    });
  }
  if (signers.some((s) => s.keyBinding === 'self_certifying')) {
    notChecked.push({
      code: 'key_status',
      text: 'Whether a key was later replaced or revoked. A DID named after its key says nothing about what happened to the key afterwards.',
    });
  }

  return {
    ...worst,
    proof: {
      version: p.version,
      envelopeId,
      documentHash,
      created: text(p.created),
      verificationUrl: text(p.verificationUrl),
    },
    document,
    signers,
    checked,
    notChecked: [...notChecked, ...ALWAYS_NOT_CHECKED],
  };
}

/**
 * Check a BKey-signed PDF from its bytes: read the attached proof, then check
 * every signer in it.
 *
 * Makes no request, reads no file, and never throws for anything in the
 * bytes. The only code that can reach the network is the `resolveDid` you
 * pass in, and it is called only for a signer whose key their DID is not
 * named after.
 */
export async function verifyPdf(
  pdf: Uint8Array | ArrayBuffer,
  options: VerifyOptions = {},
): Promise<VerifyResult> {
  const extracted = await extractProof(pdf, options);
  if (!extracted.ok) return failed(extracted.status, extracted.reason, extracted.detail);
  try {
    return await verifyProof(extracted.proof, options);
  } catch {
    // Not reachable by any proof known to the tests. If one gets here, it is
    // not a proof this package can vouch for, and the caller is not thrown at.
    return failed('invalid', 'proof_malformed', 'The proof could not be checked.');
  }
}
