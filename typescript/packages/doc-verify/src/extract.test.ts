// copyright © 2026 bkey inc. all rights reserved.

import { deflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  blankPdf,
  concat,
  pdfWithAttachments,
  pdfWithProof,
  PROOF_NAME,
  startxrefOf,
  streamObject,
  writePdf,
} from '../test/support.js';
import { DEFAULT_MAX_PDF_BYTES, extractProof, type ExtractReason } from './extract.js';

const PROOF = { type: 'BKeySignProof', version: 2, note: 'Zoë — ✓', signers: [{ n: 0.1 }] };
const json = (value: unknown) => Buffer.from(JSON.stringify(value, null, 2), 'utf8');

const REASONS: ExtractReason[] = [
  'input_not_bytes',
  'pdf_too_large',
  'not_a_pdf',
  'pdf_malformed',
  'pdf_unsupported',
  'pdf_limits_exceeded',
  'proof_ambiguous',
  'proof_missing',
  'proof_malformed',
];

async function reasonOf(pdf: Uint8Array, options = {}): Promise<string> {
  const result = await extractProof(pdf, options);
  return result.ok ? 'ok' : `${result.status}:${result.reason}`;
}

describe('extractProof reads the attached proof', () => {
  it('from a PDF saved as the server saves it (compressed object streams)', async () => {
    const pdf = await pdfWithProof(PROOF);
    // The server's layout: no plain "xref" table anywhere in the file.
    expect(Buffer.from(pdf).toString('latin1')).not.toMatch(/\nxref\n/);
    expect(await extractProof(pdf)).toEqual({ ok: true, proof: PROOF });
  });

  it('from a PDF with a plain cross-reference table', async () => {
    const pdf = await pdfWithProof(PROOF, { objectStreams: false });
    expect(Buffer.from(pdf).toString('latin1')).toMatch(/\nxref\n/);
    expect(await extractProof(pdf)).toEqual({ ok: true, proof: PROOF });
  });

  it('from an ArrayBuffer, and from a hand-written PDF with an uncompressed attachment', async () => {
    const pdf = pdfWithAttachments([{ key: PROOF_NAME, data: json(PROOF) }]);
    const buffer = pdf.buffer.slice(pdf.byteOffset, pdf.byteOffset + pdf.byteLength) as ArrayBuffer;
    expect(await extractProof(buffer)).toEqual({ ok: true, proof: PROOF });
  });

  it('from a stream with a PNG predictor', async () => {
    // Rows of four bytes, each led by its filter: 0 (as is), then 2 (add the row above).
    const text = Buffer.from('{"a":"bcdef"}   ', 'latin1');
    const rows: number[] = [];
    for (let r = 0; r * 4 < text.length; r += 1) {
      rows.push(r === 0 ? 0 : 2);
      for (let i = 0; i < 4; i += 1) {
        const up = r === 0 ? 0 : text[(r - 1) * 4 + i]!;
        rows.push((text[r * 4 + i]! - up) & 0xff);
      }
    }
    const pdf = pdfWithAttachments([
      {
        key: PROOF_NAME,
        data: deflateSync(Uint8Array.from(rows)),
        dict: '/Filter [/FlateDecode] /DecodeParms [<< /Predictor 12 /Columns 4 >>]',
      },
    ]);
    expect(await extractProof(pdf)).toEqual({ ok: true, proof: { a: 'bcdef' } });
  });

  it('as the newest revision has it, when the file was updated in place', async () => {
    const first = pdfWithAttachments([{ key: PROOF_NAME, data: json({ revision: 1 }) }]);
    // Object 5 is the attachment's content; a later revision replaces it.
    const updated = writePdf([streamObject('/Type /EmbeddedFile', json({ revision: 2 }))], {
      prefix: first,
      firstNumber: 5,
      prev: startxrefOf(first),
    });
    expect(await extractProof(first)).toEqual({ ok: true, proof: { revision: 1 } });
    expect(await extractProof(updated)).toEqual({ ok: true, proof: { revision: 2 } });
  });
});

describe('extractProof on files that are not a signed copy', () => {
  it('says a PDF with nothing attached has no proof', async () => {
    expect(await reasonOf(await blankPdf())).toBe('invalid:proof_missing');
    const other = pdfWithAttachments([{ key: 'notes.json', data: json(PROOF) }]);
    expect(await reasonOf(other)).toBe('invalid:proof_missing');
  });

  it('says what is not a PDF, and what is not bytes', async () => {
    expect(await reasonOf(new Uint8Array(0))).toBe('invalid:not_a_pdf');
    expect(await reasonOf(Buffer.from('PK\u0003\u0004 a zip file'))).toBe('invalid:not_a_pdf');
    expect(await reasonOf('%PDF-1.7' as unknown as Uint8Array)).toBe('invalid:input_not_bytes');
    expect(await reasonOf(null as unknown as Uint8Array)).toBe('invalid:input_not_bytes');
  });

  it('does not read a file over the size limit', async () => {
    const pdf = await pdfWithProof(PROOF);
    expect(await reasonOf(pdf, { maxPdfBytes: pdf.length - 1 })).toBe('unverifiable:pdf_too_large');
    expect(await reasonOf(pdf, { maxPdfBytes: pdf.length })).toBe('ok');
    const huge = new Uint8Array(DEFAULT_MAX_PDF_BYTES + 1);
    huge.set(Buffer.from('%PDF-1.7\n'));
    expect(await reasonOf(huge)).toBe('unverifiable:pdf_too_large');
  });

  it('never reads a proof out of a file cut short, wherever it is cut', async () => {
    for (const pdf of [await pdfWithProof(PROOF), await pdfWithProof(PROOF, { objectStreams: false })]) {
      let cuts = 0;
      for (let length = 0; length < pdf.length - 8; length += 23) {
        const result = await extractProof(pdf.subarray(0, length));
        expect(result.ok, `cut at ${length} of ${pdf.length}`).toBe(false);
        cuts += 1;
      }
      expect(cuts).toBeGreaterThan(30);
    }
  });

  it('refuses two attached files that could each be the proof', async () => {
    const twoKeys = pdfWithAttachments([
      { key: PROOF_NAME, data: json({ pick: 1 }) },
      { key: PROOF_NAME, data: json({ pick: 2 }) },
    ]);
    expect(await reasonOf(twoKeys)).toBe('invalid:proof_ambiguous');
    // One reader goes by the key in the tree, another by the file's own name.
    const keyAndName = pdfWithAttachments([
      { key: PROOF_NAME, filename: 'a.json', data: json({ pick: 1 }) },
      { key: 'b.json', filename: PROOF_NAME, data: json({ pick: 2 }) },
    ]);
    expect(await reasonOf(keyAndName)).toBe('invalid:proof_ambiguous');
  });

  it('refuses a dictionary that names a member twice, which readers resolve differently', async () => {
    const names = (n: number) => `/Names << /EmbeddedFiles << /Names [(${PROOF_NAME}) ${n} 0 R] >> >>`;
    const spec = (n: number) => `<< /Type /Filespec /F (${PROOF_NAME}) /EF << /F ${n} 0 R >> >>`;
    const pdf = writePdf([
      `<< /Type /Catalog ${names(2)} ${names(4)} >>`,
      spec(3),
      streamObject('', json({ pick: 1 })),
      spec(5),
      streamObject('', json({ pick: 2 })),
    ]);
    expect(await reasonOf(pdf)).toBe('invalid:pdf_malformed');
  });

  it('reads one attachment listed twice, or matched by key and by name, as one', async () => {
    const spec = `<< /Type /Filespec /F (${PROOF_NAME}) /UF (${PROOF_NAME}) /EF << /F 3 0 R >> >>`;
    const listed = (names: string, kids = '') =>
      writePdf([
        `<< /Type /Catalog /Names << /EmbeddedFiles << /Names [${names}] ${kids} >> >> >>`,
        spec,
        streamObject('', json({ pick: 1 })),
        `<< /Names [(${PROOF_NAME}) 2 0 R] >>`,
      ]);
    expect(await extractProof(listed(`(${PROOF_NAME}) 2 0 R`))).toEqual({ ok: true, proof: { pick: 1 } });
    expect(await extractProof(listed(`(${PROOF_NAME}) 2 0 R (other.json) 2 0 R`))).toEqual({ ok: true, proof: { pick: 1 } });
    expect(await extractProof(listed(`(${PROOF_NAME}) 2 0 R`, '/Kids [4 0 R]'))).toEqual({ ok: true, proof: { pick: 1 } });
  });

  describe('refuses what two readers would read two ways', () => {
    /** A PDF whose proof stream is written out by hand, byte for byte. */
    const withStream = (object: string) =>
      writePdf([
        `<< /Type /Catalog /Names << /EmbeddedFiles << /Names [(${PROOF_NAME}) 2 0 R] >> >> >>`,
        `<< /Type /Filespec /F (${PROOF_NAME}) /EF << /F 3 0 R >> >>`,
        object,
      ]);

    it('a stream keyword without the line end the format requires', async () => {
      expect(await extractProof(withStream('<< /Length 4 >>\nstream\nnull\nendstream'))).toEqual({ ok: true, proof: null });
      expect(await extractProof(withStream('<< /Length 4 >>\nstream\r\nnull\r\nendstream'))).toEqual({ ok: true, proof: null });
      // No line end: a strict reader sees no stream here at all.
      expect(await reasonOf(withStream('<< /Length 4 >>streamnull\nendstream'))).toBe('invalid:pdf_malformed');
      expect(await reasonOf(withStream('<< /Length 4 >>\nstream null\nendstream'))).toBe('invalid:pdf_malformed');
      // A lone CR is not a line end: readers differ on whether it is data.
      expect(await reasonOf(withStream('<< /Length 4 >>\nstream\rnull\nendstream'))).toBe('invalid:pdf_malformed');
      expect(await reasonOf(withStream('<< /Length 2 >>\nstream\r{}\nendstream'))).toBe('invalid:pdf_malformed');
    });

    it('a stream whose /Length does not end at endstream', async () => {
      // By /Length the proof is {"a":1}; by the keyword it is longer.
      expect(await reasonOf(withStream('<< /Length 7 >>\nstream\n{"a":1}   \nendstream'))).toBe('invalid:pdf_malformed');
      expect(await reasonOf(withStream('<< /Length 7 >>\nstream\n{"a":1}\n\nendstream'))).toBe('invalid:pdf_malformed');
      expect(await reasonOf(withStream('<< /Length 7 >>\nstream\n{"a":1}'))).toBe('invalid:pdf_malformed');
      expect(await extractProof(withStream('<< /Length 7 >>\nstream\n{"a":1}endstream'))).toEqual({ ok: true, proof: { a: 1 } });
    });

    it('true, false or null run into the next word', async () => {
      const catalog = (extra: string) => writePdf([`<< /Type /Catalog /X ${extra} >>`]);
      expect(await reasonOf(catalog('[true false null]'))).toBe('invalid:proof_missing');
      expect(await reasonOf(catalog('[true/A null[]false(x)]'))).toBe('invalid:proof_missing');
      expect(await reasonOf(catalog('[truefalse]'))).toBe('invalid:pdf_malformed');
      expect(await reasonOf(catalog('[null1]'))).toBe('invalid:pdf_malformed');
      expect(await reasonOf(catalog('[falsenull]'))).toBe('invalid:pdf_malformed');
    });

    it('a cross-reference section that lists one object twice', async () => {
      const good = pdfWithAttachments([{ key: PROOF_NAME, data: json({ pick: 1 }) }]);
      const text = Buffer.from(good).toString('latin1');
      // Split "1 5" into "1 5" and a second subsection that lists object 5 again.
      const row = /(\d{10} 00000 n \n)trailer/.exec(text)![1]!;
      const twice = text.replace('trailer', `5 1\n${row.replace(/^\d{10}/, '0000000009')}trailer`);
      expect(await reasonOf(Buffer.from(text, 'latin1'))).toBe('ok');
      expect(await reasonOf(Buffer.from(twice, 'latin1'))).toBe('invalid:pdf_malformed');
    });

    it('a table with a cross-reference stream beside it (/XRefStm)', async () => {
      const good = pdfWithAttachments([{ key: PROOF_NAME, data: json({ pick: 1 }) }]);
      const text = Buffer.from(good).toString('latin1').replace('/Root 1 0 R', '/Root 1 0 R /XRefStm 9');
      expect(await reasonOf(Buffer.from(text, 'latin1'))).toBe('unverifiable:pdf_unsupported');
    });
  });

  it('says a predictor with rows wider than it undoes is not supported, not damaged', async () => {
    const wide = (columns: number) =>
      pdfWithAttachments([
        {
          key: PROOF_NAME,
          data: deflateSync(Uint8Array.from([0, ...Buffer.from('{}'.padEnd(columns))])),
          dict: `/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns ${columns} >>`,
        },
      ]);
    expect(await extractProof(wide(64))).toEqual({ ok: true, proof: {} });
    expect(await reasonOf(wide(65))).toBe('unverifiable:pdf_unsupported');
    expect(await reasonOf(wide(0))).toBe('invalid:pdf_malformed');
  });

  it('says a proof that is not UTF-8 JSON is malformed', async () => {
    expect(await reasonOf(await pdfWithProof(null, { raw: Buffer.from('{"type": ') }))).toBe(
      'invalid:proof_malformed',
    );
    expect(await reasonOf(await pdfWithProof(null, { raw: Uint8Array.of(0x7b, 0xff, 0x7d) }))).toBe(
      'invalid:proof_malformed',
    );
    const deep = Buffer.from('['.repeat(200_000));
    expect(await reasonOf(await pdfWithProof(null, { raw: deep }))).toBe('invalid:proof_malformed');
  });
});

describe('extractProof on hostile files', () => {
  const catalog = (extra = '') =>
    `<< /Type /Catalog /Names << /EmbeddedFiles << /Names [(${PROOF_NAME}) 2 0 R] >> >> ${extra} >>`;
  const spec = '<< /Type /Filespec /F (bkey-sign-proof.json) /EF << /F 3 0 R >> >>';

  it('stops at a compressed attachment that inflates past the limit', async () => {
    const bomb = deflateSync(Buffer.alloc(32 * 1024 * 1024, 0x20));
    expect(bomb.length).toBeLessThan(64 * 1024);
    const pdf = writePdf([catalog(), spec, streamObject('/Filter /FlateDecode', bomb)]);
    expect(await reasonOf(pdf)).toBe('unverifiable:pdf_limits_exceeded');
  });

  it('stops at an uncompressed attachment past the limit', async () => {
    const pdf = pdfWithAttachments([{ key: PROOF_NAME, data: Buffer.alloc(5000, 0x20) }]);
    expect(await reasonOf(pdf, { maxProofBytes: 4999 })).toBe('unverifiable:pdf_limits_exceeded');
  });

  it('does not follow cross-reference sections in a loop', async () => {
    const base = writePdf([catalog(), spec, streamObject('', json(PROOF))]);
    const looped = writePdf(['null'], { prefix: base, firstNumber: 9, prev: base.length });
    // The appended section names itself as the one before it.
    expect(startxrefOf(looped)).toBeGreaterThan(base.length);
    const self = writePdf(['null'], { prefix: base, firstNumber: 9, prev: startxrefOf(looped) });
    expect(await reasonOf(self)).toBe('invalid:pdf_malformed');
  });

  it('does not chase references that point at each other', async () => {
    const pdf = writePdf([catalog(), '3 0 R', '2 0 R']);
    expect(await reasonOf(pdf)).toBe('invalid:pdf_malformed');
  });

  it('stops at objects nested too deeply', async () => {
    const pdf = writePdf([catalog(`/X ${'['.repeat(5000)}${']'.repeat(5000)}`), spec, 'null']);
    expect(await reasonOf(pdf)).toBe('unverifiable:pdf_limits_exceeded');
  });

  it('refuses a stream that claims to run past the end of the file', async () => {
    const pdf = writePdf([
      catalog(),
      spec,
      concat('<< /Length 99999999 >>\nstream\n', json(PROOF), '\nendstream'),
    ]);
    expect(await reasonOf(pdf)).toBe('invalid:pdf_malformed');
  });

  it('says an encrypted PDF, or an unknown filter, is not supported', async () => {
    const objects = [catalog(), spec, streamObject('', json(PROOF))];
    const encrypted = writePdf(objects, { trailer: '/Root 1 0 R /Encrypt << /Filter /Standard >>' });
    expect(await reasonOf(encrypted)).toBe('unverifiable:pdf_unsupported');
    const filtered = writePdf([catalog(), spec, streamObject('/Filter /LZWDecode', json(PROOF))]);
    expect(await reasonOf(filtered)).toBe('unverifiable:pdf_unsupported');
  });

  it('never throws, whatever bytes are changed', async () => {
    let seed = 0x2f6e2b1;
    const random = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed;
    };
    const outcomes = new Map<string, number>();
    for (const original of [await pdfWithProof(PROOF), pdfWithAttachments([{ key: PROOF_NAME, data: json(PROOF) }])]) {
      for (let round = 0; round < 400; round += 1) {
        const pdf = original.slice();
        for (let flips = 1 + (random() % 4); flips > 0; flips -= 1) {
          pdf[random() % pdf.length] = random() & 0xff;
        }
        const result = await extractProof(pdf);
        const outcome = result.ok ? 'ok' : result.reason;
        if (!result.ok) expect(REASONS).toContain(result.reason);
        outcomes.set(outcome, (outcomes.get(outcome) ?? 0) + 1);
      }
    }
    // The changes did reach the parser: some files still read, some did not.
    expect(outcomes.get('ok')).toBeGreaterThan(0);
    expect(outcomes.size).toBeGreaterThan(1);
  });
});
