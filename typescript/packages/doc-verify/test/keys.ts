// copyright © 2026 bkey inc. all rights reserved.

// Signing keys for the tests, made and used with node:crypto, so that what
// the package verifies was signed by code that shares nothing with it.

import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58(bytes: Uint8Array): string {
  let value = 0n;
  for (const byte of bytes) value = value * 256n + BigInt(byte);
  let out = '';
  while (value > 0n) {
    out = ALPHABET[Number(value % 58n)] + out;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    out = `1${out}`;
  }
  return out;
}

export const multibase = (prefix: number[], key: Uint8Array) =>
  `z${base58(Uint8Array.from([...prefix, ...key]))}`;

export interface TestKey {
  type: 'ed25519' | 'secp256k1';
  privateKey: KeyObject;
  /** The public key as a DID document gives it. */
  publicKeyMultibase: string;
  /** Sign text as a signer's phone does; base64, as the proof stores it. */
  sign(message: string): string;
}

const b64url = (text: string) => Buffer.from(text, 'base64url');

export function ed25519Key(): TestKey {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const raw = b64url(publicKey.export({ format: 'jwk' }).x!);
  return {
    type: 'ed25519',
    privateKey,
    publicKeyMultibase: multibase([0xed, 0x01], raw),
    sign: (message) => sign(null, Buffer.from(message, 'utf8'), privateKey).toString('base64'),
  };
}

export function secp256k1Key(): TestKey {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const y = b64url(jwk.y!);
  const compressed = Uint8Array.from([y[y.length - 1]! & 1 ? 0x03 : 0x02, ...b64url(jwk.x!)]);
  return {
    type: 'secp256k1',
    privateKey,
    publicKeyMultibase: multibase([0xe7, 0x01], compressed),
    sign: (message) =>
      sign('sha256', Buffer.from(message, 'utf8'), {
        key: privateKey,
        dsaEncoding: 'ieee-p1363',
      }).toString('base64'),
  };
}
