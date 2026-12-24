// copyright © 2026 bkey inc. all rights reserved.

import { describe, expect, it } from 'vitest';
import { fixtureJson } from '../test/support.js';
import { canonicalSha256Hex, canonicalize } from './canonical.js';
import { fieldValuesCanonical, fieldValuesHash, type FieldValuesInput } from './fields.js';

interface Vectors {
  version: number;
  cases: { name: string; input: FieldValuesInput; canonical: string; hash: string }[];
}

const vectors = fixtureJson<Vectors>('doc-signing-field-values-hash-v2.json');

describe('fieldValuesHash against the shared vectors', () => {
  it('reads version 2 vectors, and more than a handful', () => {
    expect(vectors.version).toBe(2);
    expect(vectors.cases.length).toBeGreaterThanOrEqual(12);
  });

  for (const c of vectors.cases) {
    it(`${c.name}: canonical text and hash`, () => {
      expect(fieldValuesCanonical(c.input)).toBe(c.canonical);
      expect(fieldValuesHash(c.input)).toBe(c.hash);
    });
  }

  it('a changed value, salt, signer or label changes the hash', () => {
    const base = vectors.cases.find((c) => c.name === 'one_text')!;
    const field = base.input.fields[0]!;
    const changed: FieldValuesInput[] = [
      { ...base.input, fields: [{ ...field, value: 'Acme ' }] },
      { ...base.input, fields: [{ ...field, label: 'company' }] },
      { ...base.input, fields: [{ ...field, type: 'checkbox' }] },
      { ...base.input, salt: `${base.input.salt}A` },
      { ...base.input, signerId: base.input.signerId.replace('0', '1') },
      { ...base.input, fields: [] },
    ];
    for (const input of changed) expect(fieldValuesHash(input)).not.toBe(base.hash);
  });
});

describe('canonicalize', () => {
  it('sorts members, keeps array order and writes no white space', () => {
    expect(canonicalize({ b: [3, 1, { z: null, a: true }], a: 'x', 'é': 0.1 })).toBe(
      '{"a":"x","b":[3,1,{"a":true,"z":null}],"é":0.1}',
    );
  });

  it('writes numbers as ECMAScript does', () => {
    expect(canonicalize([1, 1.5, 100, 0.000001, 1e-7, -0])).toBe('[1,1.5,100,0.000001,1e-7,0]');
  });

  it('hashes the UTF-8 bytes of the text', () => {
    // SHA-256 of the two bytes "{}".
    expect(canonicalSha256Hex({})).toBe(
      '44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a',
    );
  });

  it('refuses what two readers could read differently', () => {
    expect(() => canonicalize(2 ** 53)).toThrow();
    expect(() => canonicalize(Number.NaN)).toThrow();
    expect(() => canonicalize(new Date(0))).toThrow();
    let deep: unknown = 1;
    for (let i = 0; i < 100; i += 1) deep = [deep];
    expect(() => canonicalize(deep)).toThrow();
  });
});
