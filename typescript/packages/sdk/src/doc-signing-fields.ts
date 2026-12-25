// copyright © 2026 bkey inc. all rights reserved.

import type { FillInField, SignerInput } from './doc-signing-types.js';
import { FILL_IN_FIELD_LIMITS, TEXT_FIELD_PRESETS } from './doc-signing-types.js';

/**
 * The checks the API makes of fill-in fields in a create-envelope body
 * (bkey-id-backend `src/modules/doc-signing/fields.ts`), made here first so a
 * body it is certain to refuse costs no request and no uploaded document.
 * Whether a prefill is a value its field accepts is the API's answer alone.
 */

const BOX_KEYS = ['type', 'pageNumber', 'x', 'y', 'width', 'height', 'required', 'label', 'readOnly', 'options', 'prefill'];
const OPTION_KEYS = ['preset', 'maxLength'];
const L = FILL_IN_FIELD_LIMITS;

const between = (value: unknown, min: number, max: number): boolean =>
  typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max;
const optionalBoolean = (value: unknown): boolean => value === undefined || typeof value === 'boolean';

/** What is wrong with one field, or null. */
export function fillInFieldProblem(raw: unknown): string | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return 'is not an object';
  const field = raw as Record<string, unknown>;
  if (field.type !== 'text' && field.type !== 'checkbox') return 'type must be "text" or "checkbox"';
  const unknown = Object.keys(field).find((key) => !BOX_KEYS.includes(key));
  if (unknown) return `has an unknown member "${unknown}"`;
  if (!Number.isInteger(field.pageNumber) || (field.pageNumber as number) < 1) {
    return 'pageNumber must be a whole number from 1';
  }
  for (const key of ['x', 'y'] as const) {
    if (!between(field[key], 0, 1)) return `${key} must be a number from 0 to 1`;
  }
  for (const key of ['width', 'height'] as const) {
    if (!between(field[key], 0.01, 1)) return `${key} must be a number from 0.01 to 1`;
  }
  if (!optionalBoolean(field.required)) return 'required must be true or false';
  if (!optionalBoolean(field.readOnly)) return 'readOnly must be true or false';
  const { label, options, prefill } = field;
  if (label !== undefined && label !== null) {
    if (typeof label !== 'string' || label.length < 1 || label.length > L.labelLength) {
      return `label must be 1 to ${L.labelLength} characters`;
    }
  }
  if (field.type === 'checkbox') {
    if (options !== undefined && options !== null) return 'a checkbox takes no options';
    if (prefill !== undefined && prefill !== null && typeof prefill !== 'boolean') {
      return "a checkbox's prefill must be true or false";
    }
  } else {
    if (options !== undefined && options !== null) {
      if (typeof options !== 'object' || Array.isArray(options)) return 'options must be an object';
      const opts = options as Record<string, unknown>;
      const extra = Object.keys(opts).find((key) => !OPTION_KEYS.includes(key));
      if (extra) return `options has an unknown member "${extra}"`;
      if (opts.preset !== undefined && !(TEXT_FIELD_PRESETS as readonly unknown[]).includes(opts.preset)) {
        return `options.preset must be one of: ${TEXT_FIELD_PRESETS.join(', ')}`;
      }
      if (
        opts.maxLength !== undefined &&
        !(Number.isInteger(opts.maxLength) && between(opts.maxLength, 1, L.textLength))
      ) {
        return `options.maxLength must be a whole number from 1 to ${L.textLength}`;
      }
    }
    if (prefill !== undefined && prefill !== null) {
      if (typeof prefill !== 'string' || prefill.length > L.prefillLength) {
        return `a text field's prefill must be text of at most ${L.prefillLength} characters`;
      }
    }
  }
  if (field.readOnly === true && (prefill === undefined || prefill === null)) {
    return 'a read-only field needs a prefill value';
  }
  return null;
}

type SignerWithFields = Pick<SignerInput, 'role'> & {
  placements?: { type?: string }[];
  fields?: FillInField[];
};

/**
 * What is wrong with the fill-in fields of an envelope's signers, or null.
 * A signer with no `placements` is read as having the one default signature
 * box `sendForSignature` gives them. Signers without fields are not looked at.
 */
export function fillInFieldsProblem(signers: readonly (SignerWithFields | string)[]): string | null {
  let boxes = 0;
  let any = false;
  for (const [i, signer] of signers.entries()) {
    const own = typeof signer === 'string' ? {} : signer;
    const placements = own.placements?.length ? own.placements : [{ type: 'signature' }];
    boxes += placements.length;
    if (own.fields === undefined) continue;
    const at = `signers[${i}]`;
    if (!Array.isArray(own.fields)) return `${at}.fields must be a list`;
    if (own.fields.length === 0) continue;
    any = true;
    boxes += own.fields.length;
    for (const [j, field] of own.fields.entries()) {
      const problem = fillInFieldProblem(field);
      if (problem) return `${at}.fields[${j}] ${problem}`;
    }
    if ((own.role ?? 'signer') !== 'signer') return `${at}: only a signer can be given fields to fill in`;
    if (!placements.some((p) => (p.type ?? 'signature') === 'signature')) {
      return `${at}: a signer with fields to fill in needs a signature placement`;
    }
    if (placements.length + own.fields.length > L.boxesPerSigner) {
      return `${at}: a signer can have at most ${L.boxesPerSigner} placements and fields`;
    }
  }
  if (any && boxes > L.boxesPerEnvelope) {
    return `An envelope can have at most ${L.boxesPerEnvelope} placements and fields`;
  }
  return null;
}
