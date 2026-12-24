// copyright © 2026 bkey inc. all rights reserved.

import { canonicalize } from './canonical.js';
import { sha256Hex, utf8Bytes } from './bytes.js';

/** A value a signer entered: text, a checkbox, or `null` for left blank. */
export type FieldValue = string | boolean | null;

/** The kinds of box a signer can fill in that this package knows. */
export const FIELD_TYPES = ['text', 'checkbox'] as const;
export type FieldType = (typeof FIELD_TYPES)[number];

/** What the hash of one field covers. */
export interface HashedField {
  id: string;
  type: string;
  label: string | null;
  value: FieldValue;
}

export interface FieldValuesInput {
  /** The signer's row id in the envelope (`signerId` in the proof). */
  signerId: string;
  /** The signer's `fieldValuesSalt`, as the string in the proof; never decoded. */
  salt: string;
  fields: HashedField[];
}

/** By id, compared by UTF-16 code unit: the same order in every client. */
function sortById<T extends { id: string }>(fields: T[]): T[] {
  return [...fields].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/**
 * The text that is hashed for one signer's field values (version 2, salted):
 *
 *   {"fields":[{"id","label","type","value"}...],"salt":"...","signerId":"...","v":2}
 *
 * with `fields` sorted by `id`. Version 2 is the only version: an unsalted
 * version 1 was never released.
 */
export function fieldValuesCanonical(input: FieldValuesInput): string {
  return canonicalize({
    v: 2,
    signerId: input.signerId,
    salt: input.salt,
    fields: sortById(input.fields).map((field) => ({
      id: field.id,
      type: field.type,
      label: field.label,
      value: field.value,
    })),
  });
}

/** The hash a signer signs over their field values: lower-case hex SHA-256. */
export function fieldValuesHash(input: FieldValuesInput): string {
  return sha256Hex(utf8Bytes(fieldValuesCanonical(input)));
}
