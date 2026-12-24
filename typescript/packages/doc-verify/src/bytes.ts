// copyright © 2026 bkey inc. all rights reserved.

import { sha256 } from '@noble/hashes/sha2.js';

const encoder = new TextEncoder();

export function utf8Bytes(text: string): Uint8Array {
  return encoder.encode(text);
}

/** UTF-8 text, or null when the bytes are not valid UTF-8. Never throws. */
export function utf8Text(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

/** Lower-case hex SHA-256. */
export function sha256Hex(bytes: Uint8Array): string {
  return toHex(sha256(bytes));
}

const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_VALUE = new Map<string, number>([...BASE64].map((c, i) => [c, i]));
BASE64_VALUE.set('-', 62);
BASE64_VALUE.set('_', 63);

/**
 * Decode base64 the way the BKey server reads a stored signature (Node's
 * `Buffer.from(text, 'base64')`): the standard and the URL-safe alphabet are
 * both accepted, and white space and `=` padding are skipped. Any other
 * character makes the text not base64: null.
 */
export function base64Bytes(text: string): Uint8Array | null {
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of text) {
    if (char === '=' || /\s/.test(char)) continue;
    const value = BASE64_VALUE.get(char);
    if (value === undefined) return null;
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_VALUE = new Map<string, number>([...BASE58].map((c, i) => [c, i]));

/** Decode base58 (the Bitcoin alphabet), or null for anything else. */
export function base58Bytes(text: string): Uint8Array | null {
  // A key is under 50 characters; nothing longer is worth the quadratic work.
  if (text.length === 0 || text.length > 128) return null;
  const digits: number[] = [];
  for (const char of text) {
    let carry = BASE58_VALUE.get(char);
    if (carry === undefined) return null;
    for (let i = 0; i < digits.length; i += 1) {
      carry += digits[i]! * 58;
      digits[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      digits.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let zeros = 0;
  while (zeros < text.length && text[zeros] === '1') zeros += 1;
  const out = new Uint8Array(zeros + digits.length);
  for (let i = 0; i < digits.length; i += 1) out[zeros + i] = digits[digits.length - 1 - i]!;
  return out;
}
