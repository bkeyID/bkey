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

import { checkGuestAttestation, type AttestationMethod } from './attestation.js';
import { asBytes, base64Bytes, base64Text, sha256Hex, toHex, utf8Bytes } from './bytes.js';
import { canonicalSha256Hex } from './canonical.js';
import { extractProof } from './extract.js';
import { FIELD_TYPES, fieldValuesHash, type FieldType, type HashedField } from './fields.js';
import { bindSignersToGroups, readGroups, settleGroups, type StatedGroup } from './groups.js';
import { verifyTextSignature } from './keys.js';
import type {
  CheckNote,
  Finding,
  GroupResult,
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
    code: 'issued_by_bkey',
    text: "That BKey issued this file. Anyone can make a key, name a DID after it and write a proof under it that passes every check here; what would show the file is BKey's is the seal on the PDF, which this package does not read.",
  },
  {
    code: 'signer_identity',
    text: 'Who a signer is. A valid signature shows that the holder of a key signed; nothing in the proof ties that key to a legal name, or to the person you expect. Compare each DID with one the signer gave you, or pass expectedSigners (--signer).',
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

/** The assurances of a signer who holds no key: BKey's signed record stands in for a signature. */
const RECORD_METHODS: readonly unknown[] = ['email_link', 'embedded_sender_vouched'] satisfies AttestationMethod[];

/** Who identified a signer the sender vouched for, in the words every BKey record uses. */
export function identityStatement(sender: string | null): string {
  return `Identified by ${sender ?? 'the sender'}, not by BKey`;
}

/** What the text a signer signs says, line by line. */
interface SignedText {
  requester: string;
  did: string;
  display: string;
  transaction: string;
  challenge: string;
  payloadHash: string;
  issuedAt: string;
  expiresAt: string;
}

const SIGNED_TEXT_FIRST = ' requests your signature:';
const SIGNED_TEXT_LABELS = ['Transaction', 'Requester', 'Challenge', 'Payload Hash', 'Issued At', 'Expiration Time'] as const;
const HEX_32_BYTES = /^[0-9a-f]{64}$/;
const LONE_SURROGATE = /\p{Cs}/u;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

/**
 * Take the signed text apart by position, as the server puts it together
 * (bkey-id-backend src/modules/signing/message.ts `buildSigningMessage`):
 *
 *      0  <requester> requests your signature:
 *      1  <signer DID>
 *      2
 *      3  <display text>
 *      4
 *      5  Transaction: <type>
 *      6  Requester: <requester>
 *      7  Challenge: <64 hex>
 *      8  Payload Hash: <64 hex>
 *      9  Issued At: <time>
 *     10  Expiration Time: <time>
 *
 * Exactly these eleven lines, in this order. The server replaces line breaks
 * in the requester's name and the display text, so neither can hold a line
 * of its own: a text with a line more, less, twice or elsewhere was not
 * built by the server as a signing request, whatever lines it contains.
 * Going by position is what stops a signature given for something else,
 * whose free text spells out "Transaction: doc_signing" and a payload hash,
 * from reading as a document signature. Null for any other text.
 */
export function parseSignedText(message: string): SignedText | null {
  // Half a surrogate pair is not text: encoded to bytes it becomes U+FFFD,
  // so two different strings would be the same signed bytes.
  if (LONE_SURROGATE.test(message)) return null;
  const lines = message.split('\n');
  if (lines.length !== 11 || lines[2] !== '' || lines[4] !== '') return null;
  if (!lines[0]!.endsWith(SIGNED_TEXT_FIRST)) return null;
  const requester = lines[0]!.slice(0, -SIGNED_TEXT_FIRST.length);
  const values: string[] = [];
  for (const [i, label] of SIGNED_TEXT_LABELS.entries()) {
    const line = lines[5 + i]!;
    if (!line.startsWith(`${label}: `)) return null;
    values.push(line.slice(label.length + 2));
  }
  const [transaction, requesterAgain, challenge, payloadHash, issuedAt, expiresAt] = values as [string, string, string, string, string, string];
  // The name is written twice. With no name the server writes "Unknown" on
  // the first line and nothing on the Requester line.
  if (requesterAgain !== requester && !(requesterAgain === '' && requester === 'Unknown')) return null;
  if (!HEX_32_BYTES.test(challenge) || !HEX_32_BYTES.test(payloadHash)) return null;
  // The server would write a time it does not have as nothing. A signing
  // request always has both, so a text without one is not one.
  if (!ISO_TIME.test(issuedAt) || !ISO_TIME.test(expiresAt)) return null;
  return { requester, did: lines[1]!, display: lines[3]!, transaction, challenge, payloadHash, issuedAt, expiresAt };
}

/** A DID as shown in a sentence: a proof can hold one of any length. */
const shown = (did: string): string => (did.length > 120 ? `${did.slice(0, 120)}…` : did);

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
      // Where the box is, is taken from the signed request below. What the
      // entry itself says about it is not signed and is not used.
      at: [0, 0, 0],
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
  // By page, down the page, across, as the signed request places them; then
  // by id, which the hash covers. BKey's record of an email-link signing
  // names no positions, so those answers are in id order.
  const inOrder = () =>
    fields
      .sort(
        (a, b) =>
          a.at[0]! - b.at[0]! || a.at[1]! - b.at[1]! || a.at[2]! - b.at[2]! || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
      )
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
    got.at = [want.pageNumber, want.y, want.x].map((n) =>
      typeof n === 'number' && Number.isFinite(n) ? n : 0,
    );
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
      `The signature is valid for the key in the proof, but ${shown(did)} is not named after that key, so whether the key belongs to it can only be answered by looking the DID up. No resolveDid was given.`,
    );
  }
  let document: unknown;
  try {
    document = await options.resolveDid(did);
  } catch (err) {
    const why = err instanceof Error ? err.message.slice(0, 200) : 'unknown error';
    return finding('unverifiable', 'did_resolution_failed', `Looking up ${shown(did)} failed: ${why}`);
  }
  if (document === null || document === undefined) {
    return finding('unverifiable', 'did_not_found', `No DID document was found for ${shown(did)}.`);
  }
  const doc = record(document);
  if (!doc || doc.id !== did) {
    return finding(
      'unverifiable',
      'did_resolution_failed',
      `What was returned for ${shown(did)} is not that DID's document.`,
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
      `The DID document of ${shown(did)} does not list this key for signing today. A signer who has replaced their key or closed their account since signing reads this way; so would a proof naming a key that was never theirs.`,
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
  const signedText = parseSignedText(signedMessage);
  if (
    !signedText ||
    signedText.did !== signerDid ||
    signedText.transaction !== TRANSACTION_TYPE ||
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
    signedText.payloadHash !== payloadHash ||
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
  // One signature has one spelling: the one the server writes. Otherwise the
  // same bytes could be shown as two entries that look different.
  if (!signature || base64Text(signature) !== signatureValue) {
    return fail(
      'invalid',
      'bad_signature',
      'The signature is not written as the server writes one (standard base64, padded).',
    );
  }
  if (!verifyTextSignature(utf8Bytes(signedMessage), signature, publicKeyMultibase)) {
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

/**
 * `records` receives, by `signerId`, the payload of BKey's record of a signer
 * with no key, and only once the record's signature verified and it names
 * this envelope, signer entry and document. What a signer group reads of
 * such a signer, it reads from there.
 */
async function checkSigner(
  proof: { envelopeId: string; documentHash: string },
  entry: Json,
  index: number,
  options: VerifyOptions,
  records: Map<string, Json>,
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

  if (RECORD_METHODS.includes(entry.assurance)) {
    const method = entry.assurance as AttestationMethod;
    const vouched = method === 'embedded_sender_vouched';
    // BKey's record names no DID or key for this signer, and the entry's DID,
    // key and time are unsigned: a forged PDF could put anything there. Show
    // none; a valid record gives the time.
    //
    // A signer the sender vouched for says so from the first line, whatever
    // comes of the checks. Who the sender is, is in the record: the entry's
    // own `identifiedBy` is unsigned and is never shown.
    const guest = {
      ...base,
      signerDid: null,
      verificationMethod: null,
      signedAt: null,
      ...(vouched ? { identifiedBy: null, identityStatement: identityStatement(null) } : {}),
    };
    if (!options.serverKeys) {
      return {
        ...guest,
        ...finding(
          'unverifiable',
          'server_key_required',
          vouched
            ? "This signer signed from a link the sender's own product showed them and holds no key. What stands in for their signature is BKey's own signed record, which can only be checked with BKey's published key. No serverKeys were given."
            : "This signer signed from a link sent to their email address and holds no key. What stands in for their signature is BKey's own signed record, which can only be checked with BKey's published key. No serverKeys were given.",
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
      method,
    });
    if (!attested.ok) {
      const explained: Record<typeof attested.failure, Finding> = {
        key_not_found: finding('unverifiable', 'server_key_not_found', "BKey's record of this signing was signed with a key that is not among the serverKeys given."),
        key_unusable: finding('unverifiable', 'server_key_unusable', "BKey's record of this signing could not be checked: the serverKeys given hold its key id, but no key under it that this runtime could use (an RSA key of 2048 bits or more, and WebCrypto to check with)."),
        bad_attestation: finding('invalid', 'bad_attestation', "BKey's record of this signing is missing, its signature does not verify, or it is not a record of the kind this entry says it is."),
        attestation_mismatch: finding('invalid', 'attestation_mismatch', "BKey's record of this signing names another envelope, signer, document or way of signing, or does not say who vouches for the signer."),
      };
      return { ...guest, ...explained[attested.failure] };
    }
    let sender: { identifiedBy: string; identityStatement: string } | undefined;
    if (vouched) {
      const identifiedBy = attested.payload.vouchedBy as string;
      sender = { identifiedBy, identityStatement: identityStatement(identifiedBy) };
      // The entry repeats both, unsigned. An entry that names another sender
      // than the record is not an honest account of it.
      if (
        (entry.identifiedBy !== undefined && entry.identifiedBy !== sender.identifiedBy) ||
        (entry.identityStatement !== undefined && entry.identityStatement !== sender.identityStatement)
      ) {
        return {
          ...guest,
          ...finding('invalid', 'attestation_mismatch', "This entry names another sender as having identified the signer than BKey's record of the signing does."),
        };
      }
    }
    const fields = fieldValuesHold(entry, attested.payload.fieldValuesHash, undefined);
    if (!fields) {
      return {
        ...guest,
        ...finding('invalid', 'field_values_mismatch', 'The answers shown for this signer are not the ones in the record of their signing.'),
      };
    }
    records.set(base.signerId, attested.payload);
    // When they signed is the record's word, which is signed, not the entry's.
    return {
      ...guest,
      status: 'valid',
      signedAt: attested.payload.signedAt as string,
      typedName: attested.payload.typedName as string,
      ...sender,
      fields,
    };
  }
  // An entry with no `assurance` is from before email-link signing existed:
  // every signer then signed with their own key. Any other kind is one this
  // package does not know: it is never checked as one of the kinds it does.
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

/** The reasons `bindKey` gives: the signature verified, and whose key it is could not be told. */
const KEY_NOT_TIED = ['did_resolution_required', 'did_resolution_failed', 'did_not_found', 'key_not_listed'] satisfies ReasonCode[];

/** What `--signer` takes: a DID, with no space in it. */
export const isDid = (value: string): boolean => /^did:[a-z0-9]+:\S+$/.test(value);

/** Every result says which DIDs were expected, when any were: also one that failed before a signer was read. */
export function echoExpected(result: VerifyResult, options: Pick<VerifyOptions, 'expectedSigners'>): VerifyResult {
  if (Array.isArray(options.expectedSigners) && result.expectedSigners === undefined) {
    result.expectedSigners = [...new Set(options.expectedSigners.filter((did): did is string => typeof did === 'string'))];
  }
  return result;
}

/**
 * Hold the signers to the DIDs the caller expects (`expectedSigners`). The
 * signers and groups are settled first and are not changed by this: a group
 * is counted exactly as it would be without it. A DID that is a member of a
 * group is present only if the group counted their signature.
 */
function holdToExpected(
  signers: SignerResult[],
  groups: GroupResult[],
  expectedSigners: readonly string[] | undefined,
): { signers: SignerResult[]; missing?: Finding; expected?: string[] } {
  if (!Array.isArray(expectedSigners)) return { signers };
  const expected = [...new Set(expectedSigners.filter((did): did is string => typeof did === 'string'))];
  const counted = (s: SignerResult) =>
    s.status === 'valid' &&
    (s.groupId === undefined || groups.some((g) => g.groupId === s.groupId && g.signed.includes(s.signerId)));
  const absent = expected.filter((did) => !signers.some((s) => s.signerDid === did && counted(s)));
  // "Cannot tell" only for an entry whose signature verified: one the group
  // did not count, or one whose key could not be tied to the DID from the
  // file. The DID an entry names is not signed until then: an entry that
  // fails, or holds no key to check with, shows nothing, and the DID is
  // missing.
  const open = (s: SignerResult) =>
    s.status === 'valid' || (s.reason !== undefined && (KEY_NOT_TIED as readonly string[]).includes(s.reason));
  const named = absent.every((did) => signers.some((s) => s.signerDid === did && open(s)));
  const missing =
    absent.length === 0
      ? undefined
      : finding(
          named ? 'unverifiable' : 'invalid',
          'expected_signer_missing',
          named
            ? `No signature that counts here is by ${absent.map(shown).join(', ')}: a key signed under that DID, but the key could not be tied to the DID from the file, or the signer was not counted in their signer group.`
            : `No signer in this file is ${absent.map(shown).join(', ')}, which you expected to have signed.`,
        );
  const held = signers.map((s) =>
    s.status !== 'valid' || (s.signerDid !== null && expected.includes(s.signerDid))
      ? s
      : {
          ...s,
          ...finding(
            'unverifiable',
            'signer_not_expected',
            s.signerDid === null
              ? 'The record of this signing checks, but this signer has no DID, so they are not one of the DIDs you expected.'
              : 'The signature checks, but this DID is not one you expected. Anyone can make a key, name a DID after it and sign with it.',
          ),
        },
  );
  return { signers: held, missing, expected };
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
  return echoExpected(await checkProof(proof, options), options);
}

async function checkProof(proof: unknown, options: VerifyOptions): Promise<VerifyResult> {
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
  const signed = new Set<string>();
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
    // One act of signing is one signer. An entry copied under another
    // signerId would otherwise count the same signature twice: nothing in
    // a request without fields names the signerId.
    // Compared as the bytes that are verified, not as the text in the
    // proof: one signature can be spelled more than one way.
    const { signedMessage, signatureValue, attestationJws } = entry;
    const signatureBytes = typeof signatureValue === 'string' ? base64Bytes(signatureValue) : null;
    const acts = [
      typeof signedMessage === 'string' ? `text:${sha256Hex(utf8Bytes(signedMessage))}` : null,
      // The first 64 bytes: a 65th is ignored when a signature is checked.
      signatureBytes && signatureBytes.length > 0 ? `signature:${toHex(signatureBytes.subarray(0, 64))}` : null,
      typeof attestationJws === 'string' ? `record:${attestationJws}` : null,
    ];
    for (const once of acts) {
      if (once === null) continue;
      if (signed.has(once)) {
        return failed('invalid', 'signer_duplicate', 'Two signer entries in the proof hold the same signature.');
      }
      signed.add(once);
    }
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

  // Signer groups ("any M of these N"). Absent: the proof has none, and is
  // read as it always was. Present: refused here if it cannot be an honest
  // account of the signers above.
  let statedGroups: StatedGroup[] = [];
  if (p.groups !== undefined) {
    const read = readGroups(p.groups, ids);
    if (!read.ok) return failed(read.status, read.reason, read.detail);
    statedGroups = read.groups;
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
    const original = asBytes(options.original);
    const matches = original !== null && sha256Hex(original) === documentHash;
    document = matches
      ? valid
      : finding('invalid', 'document_hash_mismatch', 'The original supplied is not the document the proof names: its SHA-256 differs.');
    notChecked.push({
      code: 'pdf_content',
      text: 'That the pages of the signed PDF are the original with stamps added and nothing else changed. The original you supplied was checked against the proof; the signed PDF\'s pages were not compared with it.',
    });
  }

  const checkedSigners: SignerResult[] = [];
  const records = new Map<string, Json>();
  for (const [index, entry] of entries.entries()) {
    checkedSigners.push(await checkSigner(named, entry, index, options, records));
  }
  // Also with no group stated: a signer who signed as a member of one is
  // then a signer whose group the proof does not account for.
  const binding = bindSignersToGroups(statedGroups, entries, checkedSigners, records);
  const groups: GroupResult[] = settleGroups(statedGroups, binding, entries, records);
  const { signers, missing, expected } = holdToExpected(binding.signers, groups, options.expectedSigners);

  const all: Finding[] = [...signers, ...groups, document, ...(missing ? [missing] : [])];
  // A proof for another envelope than the one asked about is the wrong
  // file, however sound it is: that comes first.
  const otherEnvelope =
    typeof options.envelopeId === 'string' && options.envelopeId.toLowerCase() !== envelopeId.toLowerCase()
      ? finding('invalid', 'envelope_mismatch', `The proof in this file is for envelope ${shown(envelopeId)}, not the one asked about.`)
      : undefined;
  const worst =
    otherEnvelope ??
    all.find((f) => f.status === 'invalid') ??
    all.find((f) => f.status === 'unverifiable') ??
    valid;

  const checked: CheckNote[] = [
    { code: 'proof_read', text: 'The proof was read out of the PDF and is a version this package knows.' },
    {
      code: 'signatures',
      text: 'For each signer with a key: the signature over the signed text; that the text is a document signing request addressed to that signer, line for line as the server writes one, and names the request by hash; and that the request names this envelope and document hash.',
    },
    {
      code: 'key_belongs_to_did',
      text: "For each such signer: whether the key is the one their DID is named after or, failing that, is listed in the DID document a resolveDid you passed returned. Each signer's keyBinding says which; null means neither.",
    },
  ];
  if (expected) {
    checked.push({
      code: 'expected_signers',
      text: 'That each DID you named has a signature that checks (for a member of a signer group, one the group counted), and that no signer has a DID you did not name. That each DID is the person you mean rests on where you got it.',
    });
  }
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
  if (groups.length > 0) {
    checked.push({
      code: 'groups',
      text: "For each signer group: that the hash of its members is the hash of the members it names, made again here, and that those are exactly the members it lists as signed and as not signed, each once; who signed, counted again from the signatures that check, each distinct signer once, and compared with the threshold; what the proof says of the outcome was not relied on. For each member counted: that what they signed (their request, or BKey's record for a member who signed from an email link) names this group, its name, its threshold, its size and that hash of its members; and that they sit in their own seat (the DID that signed, or the address in BKey's record, is the one the members name for it).",
    });
    notChecked.push({
      code: 'group_members',
      text: "What became of the members of a signer group who did not sign. Who they are (a DID, or the hash of an email address) is in the members every counted member signed; their names and why they did not sign (not needed, declined, did not sign) are the proof's word, and no signature covers those.",
    });
    notChecked.push({
      code: 'group_member_identity',
      text: "That the members of a signer group are the people the sender chose, and that they are different people. Every counted member signed the same list of members, so nobody can be added to a group whose members signed; but if every counted signature was made by one forger, with one list they all name, nothing in the file tells. Two members with different DIDs, keys or addresses are counted as two; whether they are two people the file cannot say. Compare each counted signer's DID with the people you expect.",
    });
    if (groups.some((group) => group.seatUnconfirmed.length > 0)) {
      notChecked.push({
        code: 'group_seat_address',
        text: "That a group member invited by email address who signed in the app, with an account, is that address's owner. The members name the seat by the address; the signature is by a DID; the file holds nothing that ties the two. Such a member is not counted here. BKey's own check counts them when its records hold that account for the seat: that is BKey's word, as the binding of an address to an account always is.",
      });
    }
  }
  if (signers.some((s) => s.assurance === 'embedded_sender_vouched')) {
    if (signers.some((s) => s.assurance === 'embedded_sender_vouched' && s.status === 'valid')) {
      checked.push({
        code: 'sender_vouched_attestation',
        text: "For each signer the sender vouched for: BKey's signed record of the signing, with the serverKeys given; that it is a record of that kind and no other, names who vouches, and names this envelope, signer entry and document hash.",
      });
    }
    // Said whether or not the record checked: what such a signer is does not
    // depend on it.
    notChecked.push({
      code: 'sender_vouched_signer',
      text: 'Who a signer identified by the sender is. BKey did not identify them: the sender\'s own product handed them the signing link, and nobody showed control of a mailbox or of a key. "valid" for them means only that BKey\'s record says someone opened that link, typed that name and agreed, and names the sender who vouches for who it was. It rests on the sender\'s word for the person, and on BKey\'s word and the serverKeys you supplied for the record. Any email address shown for them is one the sender named.',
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
    ...(groups.length > 0 ? { groups } : {}),
    ...(expected ? { expectedSigners: expected } : {}),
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
  if (!extracted.ok) return echoExpected(failed(extracted.status, extracted.reason, extracted.detail), options);
  try {
    return await verifyProof(extracted.proof, options);
  } catch {
    // Not reachable by any proof known to the tests. A failure of this
    // code is not a finding about the proof: nothing was checked, and the
    // caller is not thrown at.
    return echoExpected(
      failed('unverifiable', 'internal_error', 'This package failed while checking the proof. That says nothing about the proof.'),
      options,
    );
  }
}
