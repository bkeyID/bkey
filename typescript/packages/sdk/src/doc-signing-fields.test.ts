// copyright © 2026 bkey inc. all rights reserved.

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { BKey } from './client.js';
import { fillInFieldProblem, fillInFieldsProblem } from './doc-signing-fields.js';
import { FILL_IN_FIELD_LIMITS, type FillInField, type Placement } from './doc-signing-types.js';

const box = { pageNumber: 1, x: 0.1, y: 0.5, width: 0.3, height: 0.04 };
const text = (extra: Record<string, unknown> = {}) => ({ type: 'text', ...box, ...extra }) as FillInField;
const check = (extra: Record<string, unknown> = {}) => ({ type: 'checkbox', ...box, ...extra }) as FillInField;
const signature: Placement = { pageNumber: 1, x: 0.1, y: 0.8, width: 0.3, height: 0.07 };

function client(): BKey {
  return new BKey({ apiUrl: 'https://api.bkey.id', accessToken: 'tok' });
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('fillInFieldProblem', () => {
  it('accepts what the API accepts', () => {
    const good = [
      text(),
      text({ required: false, label: 'Company', readOnly: false, options: null, prefill: null }),
      text({ options: { preset: 'email', maxLength: 255 }, prefill: 'ada@example.com' }),
      text({ label: 'l'.repeat(200), prefill: 'p'.repeat(1024), readOnly: true }),
      text({ x: 0, y: 1, width: 0.01, height: 1 }),
      check(),
      check({ prefill: true, readOnly: true, options: null, label: 'I agree' }),
      check({ prefill: false, readOnly: true }),
    ];
    for (const field of good) expect(fillInFieldProblem(field), JSON.stringify(field)).toBeNull();
  });

  it('names what the API would refuse', () => {
    const bad: [unknown, string][] = [
      [null, 'is not an object'],
      [[text()], 'is not an object'],
      [{ ...box, type: 'date' }, 'type must be "text" or "checkbox"'],
      [{ ...box, type: 'dropdown' }, 'type must be "text" or "checkbox"'],
      [text({ value: 'x' }), 'has an unknown member "value"'],
      [text({ pageNumber: 0 }), 'pageNumber must be a whole number from 1'],
      [text({ pageNumber: 1.5 }), 'pageNumber must be a whole number from 1'],
      [text({ x: -0.1 }), 'x must be a number from 0 to 1'],
      [text({ y: '0.5' }), 'y must be a number from 0 to 1'],
      [text({ width: 0.001 }), 'width must be a number from 0.01 to 1'],
      [text({ height: 1.1 }), 'height must be a number from 0.01 to 1'],
      [text({ required: 'yes' }), 'required must be true or false'],
      [text({ readOnly: 1 }), 'readOnly must be true or false'],
      [text({ label: '' }), 'label must be 1 to 200 characters'],
      [text({ label: 'l'.repeat(201) }), 'label must be 1 to 200 characters'],
      [text({ options: 'email' }), 'options must be an object'],
      [text({ options: { choices: ['a'] } }), 'options has an unknown member "choices"'],
      [text({ options: { preset: 'phone' } }), 'options.preset must be one of: full_name, email, company, title'],
      [text({ options: { maxLength: 256 } }), 'options.maxLength must be a whole number from 1 to 255'],
      [text({ options: { maxLength: 0 } }), 'options.maxLength must be a whole number from 1 to 255'],
      [text({ prefill: true }), "a text field's prefill must be text of at most 1024 characters"],
      [text({ prefill: 'p'.repeat(1025) }), "a text field's prefill must be text of at most 1024 characters"],
      [text({ readOnly: true }), 'a read-only field needs a prefill value'],
      [check({ readOnly: true, prefill: null }), 'a read-only field needs a prefill value'],
      [check({ options: {} }), 'a checkbox takes no options'],
      [check({ prefill: 'yes' }), "a checkbox's prefill must be true or false"],
    ];
    for (const [field, problem] of bad) expect(fillInFieldProblem(field), JSON.stringify(field)).toBe(problem);
  });
});

describe('fillInFieldsProblem', () => {
  const many = (n: number) => Array.from({ length: n }, () => text());

  it('does not look at signers without fields', () => {
    expect(fillInFieldsProblem(['ada@example.com', { role: 'cc' }, { role: 'signer', fields: [] }])).toBeNull();
    // 300 placements and no field: the API's answer, as before fields existed.
    expect(fillInFieldsProblem([{ placements: Array.from({ length: 300 }, () => signature) }])).toBeNull();
  });

  it("applies the API's rules for a signer and for the envelope, and says which signer", () => {
    const { boxesPerSigner } = FILL_IN_FIELD_LIMITS;
    expect(fillInFieldsProblem([{ fields: [text()] }])).toBeNull();
    expect(fillInFieldsProblem([{ placements: [signature], fields: many(boxesPerSigner - 1) }])).toBeNull();
    const cases: [Parameters<typeof fillInFieldsProblem>[0], string][] = [
      [['a@example.com', { fields: [text(), text({ x: 2 })] }], 'signers[1].fields[1] x must be a number from 0 to 1'],
      [[{ fields: {} as never }], 'signers[0].fields must be a list'],
      [[{ role: 'viewer', fields: [text()] }], 'signers[0]: only a signer can be given fields to fill in'],
      [[{ placements: [{ ...signature, type: 'date' }], fields: [text()] }], 'signers[0]: a signer with fields to fill in needs a signature placement'],
      [[{ placements: [signature], fields: many(boxesPerSigner) }], 'signers[0]: a signer can have at most 100 placements and fields'],
      [[{ fields: many(99) }, { fields: many(99) }, 'c@example.com'], 'An envelope can have at most 200 placements and fields'],
    ];
    for (const [signers, problem] of cases) expect(fillInFieldsProblem(signers)).toBe(problem);
    // Exactly 200 boxes: 100 + 99 + the third signer's default signature box.
    expect(fillInFieldsProblem([{ fields: many(99) }, { fields: many(98) }, 'c@example.com'])).toBeNull();
  });
});

describe('fields on createEnvelope and sendForSignature', () => {
  const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });

  it('sends a signer\'s fields as given', async () => {
    const mock = vi.fn().mockResolvedValue(ok({ id: 'env-1', status: 'draft' }));
    vi.stubGlobal('fetch', mock);
    const fields = [text({ label: 'Company' }), check({ required: false })];
    await client().docSigning.createEnvelope({
      documentId: 'doc-1',
      title: 'NDA',
      signers: [{ signerEmail: 'ada@example.com', placements: [signature], fields }],
    });
    expect(JSON.parse(mock.mock.calls[0]![1].body).signers[0].fields).toEqual(fields);
  });

  it('refuses fields the API is certain to refuse before any request, so no document is uploaded', async () => {
    const mock = vi.fn();
    vi.stubGlobal('fetch', mock);
    const signers = [{ signerEmail: 'ada@example.com', placements: [signature], fields: [text({ readOnly: true })] }];
    const expected = { name: 'DocSigningError', code: 'invalid_argument', reason: 'invalid_fields', message: 'signers[0].fields[0] a read-only field needs a prefill value' };
    await expect(client().docSigning.createEnvelope({ documentId: 'doc-1', title: 'NDA', signers })).rejects.toMatchObject(expected);
    await expect(
      client().docSigning.sendForSignature({ file: new Uint8Array([1]), filename: 'a.pdf', signers }),
    ).rejects.toMatchObject(expected);
    expect(mock).not.toHaveBeenCalled();
  });

  it('sendForSignature keeps the fields beside the default signature box', async () => {
    const mock = vi
      .fn()
      .mockResolvedValueOnce(ok({ id: 'doc-1', pageCount: 2 }))
      .mockResolvedValueOnce(ok({ id: 'env-1', status: 'draft', signers: [] }))
      .mockResolvedValueOnce(ok({ id: 'env-1', status: 'active' }));
    vi.stubGlobal('fetch', mock);
    const fields = [text({ label: 'Company' })];
    await client().docSigning.sendForSignature({
      file: new Uint8Array([1]),
      filename: 'a.pdf',
      signers: [{ signerEmail: 'ada@example.com', fields }],
    });
    const [signer] = JSON.parse(mock.mock.calls[1]![1].body).signers;
    expect(signer.fields).toEqual(fields);
    expect(signer.placements).toHaveLength(1);
    expect(signer.placements[0].pageNumber).toBe(2);
  });

  it("reads the API's refusal where fill-in fields are off", async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({ success: false, error: { code: 'failed_precondition', message: 'doc-signing: fields for the signer to fill in are not available yet', reason: 'fillable_fields_disabled' } }),
          { status: 400, headers: { 'Content-Type': 'application/json' } },
        ),
      ),
    );
    const err = await client()
      .docSigning.createEnvelope({ documentId: 'doc-1', title: 'NDA', signers: [{ signerEmail: 'ada@example.com', placements: [signature], fields: [text()] }] })
      .catch((e: unknown) => e);
    expect(err).toMatchObject({ code: 'failed_precondition', reason: 'fillable_fields_disabled', retryable: false });
  });
});
