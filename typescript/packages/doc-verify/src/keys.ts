// copyright © 2026 bkey inc. all rights reserved.

import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58Bytes } from './bytes.js';

/** The kinds of key a BKey signer signs with. */
export type SigningKeyType = 'Ed25519VerificationKey2020' | 'EcdsaSecp256k1VerificationKey2019';

export interface SigningKey {
  type: SigningKeyType;
  /** 32 bytes for Ed25519; 33 (compressed) for secp256k1. */
  raw: Uint8Array;
}

/**
 * Decode a public key written as multibase: `z`, then base58btc of a
 * two-byte multicodec prefix and the key. `ed01` is Ed25519 and `e701` is
 * secp256k1. Anything else is null, including an X25519 key (`ec01`), which
 * agrees on secrets and cannot sign.
 */
export function decodeSigningKey(multibase: string): SigningKey | null {
  if (typeof multibase !== 'string' || !multibase.startsWith('z')) return null;
  const bytes = base58Bytes(multibase.slice(1));
  if (!bytes || bytes[1] !== 0x01) return null;
  const raw = bytes.subarray(2);
  if (bytes[0] === 0xed && raw.length === 32) return { type: 'Ed25519VerificationKey2020', raw };
  if (bytes[0] === 0xe7 && raw.length === 33) {
    return { type: 'EcdsaSecp256k1VerificationKey2019', raw };
  }
  return null;
}

/**
 * Whether `signature` is the key's signature over `message`, by the rule the
 * BKey server accepts a signer's signature with (bkey-id-backend
 * src/modules/auth/did/crypto.ts `verifyTextSignature`):
 *
 * - Ed25519: a 64-byte signature over the message itself, checked strictly
 *   as RFC 8032 says (not the looser ZIP-215 rule).
 * - secp256k1: ECDSA over SHA-256 of the message, as 64 bytes `r || s`; a
 *   65th byte (a recovery id) is ignored. A high `s` is accepted.
 *
 * False for anything that does not verify, including a key or a signature of
 * the wrong kind or length. Never throws.
 */
export function verifyTextSignature(
  message: Uint8Array,
  signature: Uint8Array,
  publicKeyMultibase: string,
): boolean {
  try {
    const key = decodeSigningKey(publicKeyMultibase);
    if (!key) return false;
    if (key.type === 'Ed25519VerificationKey2020') {
      if (signature.length !== 64) return false;
      return ed25519.verify(signature, message, key.raw, { zip215: false });
    }
    const compact = signature.length === 65 ? signature.subarray(0, 64) : signature;
    if (compact.length !== 64) return false;
    return secp256k1.verify(compact, sha256(message), key.raw, { prehash: false, lowS: false });
  } catch {
    return false;
  }
}
