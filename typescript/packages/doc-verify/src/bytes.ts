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
/** Value of each base64 character, by character code; -1 for the rest. */
const BASE64_VALUE = new Int8Array(256).fill(-1);
for (let i = 0; i < BASE64.length; i += 1) BASE64_VALUE[BASE64.charCodeAt(i)] = i;
BASE64_VALUE[0x2d] = 62; // -
BASE64_VALUE[0x5f] = 63; // _

/**
 * Decode base64 exactly as the BKey server reads a stored signature (Node's
 * `Buffer.from(text, 'base64')`): the standard and the URL-safe alphabet are
 * both read, decoding stops at the first `=`, and every other character up
 * to U+00FF is skipped. The same text gives the same bytes here as there, so
 * the two cannot disagree about a signature; bytes that are not the
 * signature simply do not verify.
 *
 * A character above U+00FF makes the text not base64: null. Node itself
 * reads such text differently from one build to the next (some skip the
 * character, some go by its low byte), so there is no one answer to match,
 * and the server never writes one.
 */
export function base64Bytes(text: string): Uint8Array | null {
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  let ended = false;
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charCodeAt(i);
    if (unit > 0xff) return null;
    if (ended) continue;
    if (unit === 0x3d) {
      ended = true;
      continue;
    }
    const value = BASE64_VALUE[unit]!;
    if (value < 0) continue;
    buffer = ((buffer << 6) | value) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

/** Standard base64 with `=` padding: what Node's `toString('base64')` writes. */
export function base64Text(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!;
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    out += BASE64[a >> 2]! + BASE64[((a & 3) << 4) | ((b ?? 0) >> 4)]!;
    out += b === undefined ? '=' : BASE64[((b & 15) << 2) | ((c ?? 0) >> 6)]!;
    out += c === undefined ? '=' : BASE64[c & 63]!;
  }
  return out;
}

/**
 * The bytes of a Uint8Array, another typed array, a DataView or an
 * ArrayBuffer; null for anything else. Goes by what the value is, not by
 * `instanceof`: bytes made in another window, worker or vm context are bytes.
 */
export function asBytes(value: unknown): Uint8Array | null {
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  const tag = Object.prototype.toString.call(value);
  if (tag === '[object ArrayBuffer]' || tag === '[object SharedArrayBuffer]') {
    try {
      return new Uint8Array(value as ArrayBuffer);
    } catch {
      return null;
    }
  }
  return null;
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
