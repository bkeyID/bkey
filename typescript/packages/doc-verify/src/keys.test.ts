// copyright © 2026 bkey inc. all rights reserved.

import { describe, expect, it } from 'vitest';
import { ed25519Key, multibase, secp256k1Key } from '../test/keys.js';
import { base58Bytes, base64Bytes, sha256Hex, toHex, utf8Bytes } from './bytes.js';
import { decodeSigningKey, verifyTextSignature } from './keys.js';

const MESSAGE = 'Owner requests your signature:\ndid:bkey:zExample\n\nSign document: Lease';
const bytes = (text: string) => base64Bytes(text)!;

describe('decoding', () => {
  it('reads base64 exactly as the server does (Node Buffer), for any text up to U+00FF', () => {
    expect(toHex(base64Bytes('+/8=')!)).toBe('fbff');
    expect(toHex(base64Bytes('-_8')!)).toBe('fbff');
    const odd = [
      '', 'Y', 'YWJjZA==', ' aGVs\nbG8= ', 'YWJjZ', 'YWJjZB', 'YWJjZP', 'YW*JjZA', 'aGVs*G8=',
      'YWJj\u00a0ZA', 'YW\u000bJj', '\u00e9YWJj', 'YWJj\u00ffZA', 'YW\u0000Jj', 'YW.Jj,ZA',
      'YW=JjZA', '=YWJj', 'YWJjZA=x', 'YWJjZA==YWJj', 'YW-_', 'a'.repeat(1001),
    ];
    for (const text of odd) {
      expect(toHex(base64Bytes(text)!), JSON.stringify(text)).toBe(Buffer.from(text, 'base64').toString('hex'));
    }
  });

  it('refuses base64 with a character above U+00FF, which Node builds read differently', () => {
    // Node on one machine reads U+0141 as "A" (its low byte) and on another
    // skips it: no one answer to match, so none is given.
    for (const text of ['\u0141YWJj', '\u013dYWJj', 'YW\u203dJj', 'YWJj\u2028ZA', '\ud83d\ude00YWJj', 'YWJj\ufeff', 'YWJjZA==\u0141']) {
      expect(base64Bytes(text), JSON.stringify(text)).toBeNull();
    }
  });

  it('reads base58, keeping leading zero bytes', () => {
    expect(toHex(base58Bytes('11StV1DL6CwTryKyV')!)).toBe('000068656c6c6f20776f726c64');
    expect(base58Bytes('0OIl')).toBeNull();
    expect(base58Bytes('')).toBeNull();
    expect(base58Bytes('z'.repeat(129))).toBeNull();
  });

  it('hashes with SHA-256', () => {
    expect(sha256Hex(utf8Bytes('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('reads an Ed25519 and a secp256k1 key from multibase, and nothing else', () => {
    // The first example key of the did:key method specification.
    const example = decodeSigningKey('z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK');
    expect(example?.type).toBe('Ed25519VerificationKey2020');
    expect(example?.raw.length).toBe(32);
    expect(decodeSigningKey(secp256k1Key().publicKeyMultibase)?.raw.length).toBe(33);
    // An X25519 key agrees on secrets; it cannot sign.
    expect(decodeSigningKey(multibase([0xec, 0x01], new Uint8Array(32)))).toBeNull();
    expect(decodeSigningKey(multibase([0xed, 0x01], new Uint8Array(31)))).toBeNull();
    expect(decodeSigningKey('6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK')).toBeNull();
    expect(decodeSigningKey(null as unknown as string)).toBeNull();
  });
});

describe('verifyTextSignature, on signatures made by node:crypto', () => {
  for (const make of [ed25519Key, secp256k1Key]) {
    const key = make();
    const signature = bytes(key.sign(MESSAGE));

    it(`${key.type}: accepts the signer's signature over the message`, () => {
      expect(signature.length).toBe(64);
      expect(verifyTextSignature(utf8Bytes(MESSAGE), signature, key.publicKeyMultibase)).toBe(true);
    });

    it(`${key.type}: refuses another message, another key, a changed signature`, () => {
      const pub = key.publicKeyMultibase;
      expect(verifyTextSignature(utf8Bytes(`${MESSAGE} `), signature, pub)).toBe(false);
      expect(verifyTextSignature(utf8Bytes(MESSAGE), signature, make().publicKeyMultibase)).toBe(false);
      for (const at of [0, 31, 32, 63]) {
        const changed = signature.slice();
        changed[at]! ^= 1;
        expect(verifyTextSignature(utf8Bytes(MESSAGE), changed, pub)).toBe(false);
      }
      expect(verifyTextSignature(utf8Bytes(MESSAGE), signature.subarray(0, 63), pub)).toBe(false);
      expect(verifyTextSignature(utf8Bytes(MESSAGE), new Uint8Array(0), pub)).toBe(false);
    });
  }

  it('does not take a signature of one kind for a key of the other', () => {
    const ed = ed25519Key();
    const ec = secp256k1Key();
    expect(verifyTextSignature(utf8Bytes(MESSAGE), bytes(ed.sign(MESSAGE)), ec.publicKeyMultibase)).toBe(false);
    expect(verifyTextSignature(utf8Bytes(MESSAGE), bytes(ec.sign(MESSAGE)), ed.publicKeyMultibase)).toBe(false);
  });

  it('secp256k1: ignores a 65th recovery byte, as the server does', () => {
    const key = secp256k1Key();
    const signature = Uint8Array.from([...bytes(key.sign(MESSAGE)), 27]);
    expect(verifyTextSignature(utf8Bytes(MESSAGE), signature, key.publicKeyMultibase)).toBe(true);
  });

  it('Ed25519: refuses a signature whose S is not reduced (RFC 8032, not ZIP-215)', () => {
    const key = ed25519Key();
    const signature = bytes(key.sign(MESSAGE));
    // S + L is the same point equation with a second encoding of S.
    const L = 2n ** 252n + 27742317777372353535851937790883648493n;
    let s = 0n;
    for (let i = 63; i >= 32; i -= 1) s = s * 256n + BigInt(signature[i]!);
    s += L;
    const forged = signature.slice();
    for (let i = 32; i < 64; i += 1) {
      forged[i] = Number(s & 0xffn);
      s >>= 8n;
    }
    expect(verifyTextSignature(utf8Bytes(MESSAGE), forged, key.publicKeyMultibase)).toBe(false);
  });

  it('never throws for a key that is not one', () => {
    const signature = bytes(ed25519Key().sign(MESSAGE));
    for (const key of ['', 'z', 'zzzz', 'not a key', multibase([0xec, 0x01], new Uint8Array(32))]) {
      expect(verifyTextSignature(utf8Bytes(MESSAGE), signature, key)).toBe(false);
    }
  });
});
