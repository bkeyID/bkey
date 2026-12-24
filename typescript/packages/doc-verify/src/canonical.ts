// copyright © 2026 bkey inc. all rights reserved.

import { sha256Hex, utf8Bytes } from './bytes.js';

/**
 * The canonical JSON text BKey hashes: RFC 8785 (JCS) for the values a proof
 * holds. Object members are sorted by key (by UTF-16 code unit), arrays keep
 * their order, there is no white space, and strings and numbers are written
 * as ECMAScript's `JSON.stringify` writes them.
 *
 * This is the same rule as the server's (bkey-id-backend
 * src/shared/canonical-json.ts), for values that came out of `JSON.parse`.
 * Like the server it refuses a number that is not finite, and an integer
 * beyond 2^53 - 1, which another reader of the same JSON could read as a
 * different number. It also refuses nesting deeper than 64 levels.
 *
 * Throws on a value it refuses; callers treat that as "does not match".
 */
export function canonicalize(value: unknown, depth = 0): string {
  if (depth > 64) throw new Error('canonicalize: nested too deeply');
  if (value === null) return 'null';
  if (typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('canonicalize: number is not finite');
    if (Number.isInteger(value) && Math.abs(value) > Number.MAX_SAFE_INTEGER) {
      throw new Error('canonicalize: integer exceeds 2^53 - 1');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      parts.push(Object.hasOwn(value, i) ? canonicalize(value[i], depth + 1) : 'null');
    }
    return `[${parts.join(',')}]`;
  }
  if (typeof value !== 'object') {
    throw new Error(`canonicalize: ${typeof value} is not a JSON value`);
  }
  const proto: unknown = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new Error('canonicalize: not a plain object');
  }
  const object = value as Record<string, unknown>;
  const members = Object.keys(object)
    .sort()
    .filter((key) => object[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonicalize(object[key], depth + 1)}`);
  return `{${members.join(',')}}`;
}

/** Lower-case hex SHA-256 of the UTF-8 bytes of the canonical text. */
export function canonicalSha256Hex(value: unknown): string {
  return sha256Hex(utf8Bytes(canonicalize(value)));
}
