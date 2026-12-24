// copyright © 2026 bkey inc. all rights reserved.

// Builds the PDFs the tests read. Nothing here is published.

import { readFileSync } from 'node:fs';
import { PDFDocument } from 'pdf-lib';

export const PROOF_NAME = 'bkey-sign-proof.json';

export function fixture(name: string): Uint8Array {
  return new Uint8Array(readFileSync(new URL(`./fixtures/${name}`, import.meta.url)));
}

export function fixtureJson<T>(name: string): T {
  return JSON.parse(Buffer.from(fixture(name)).toString('utf8')) as T;
}

/** A one-page PDF with nothing attached: what a sender uploads. */
export async function blankPdf(width = 612, height = 792): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.addPage([width, height]);
  return doc.save();
}

/**
 * A PDF with `proof` attached the way the BKey server attaches it
 * (bkey-id-backend src/modules/doc-signing/pdf.service.ts `embedSignatures`):
 * pdf-lib loads the original, attaches `JSON.stringify(proof, null, 2)` as
 * `bkey-sign-proof.json`, and saves. The server's defaults write compressed
 * object streams; `objectStreams: false` writes a plain cross-reference table.
 */
export async function pdfWithProof(
  proof: unknown,
  options: { original?: Uint8Array; objectStreams?: boolean; raw?: Uint8Array } = {},
): Promise<Uint8Array> {
  const doc = await PDFDocument.load(options.original ?? (await blankPdf()));
  await doc.attach(options.raw ?? Buffer.from(JSON.stringify(proof, null, 2)), PROOF_NAME, {
    mimeType: 'application/json',
    description: 'BKey Sign cryptographic signature proof',
  });
  return doc.save({ useObjectStreams: options.objectStreams ?? true });
}

const latin1 = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));

export function concat(...parts: (Uint8Array | string)[]): Uint8Array {
  const bytes = parts.map((p) => (typeof p === 'string' ? latin1(p) : p));
  const out = new Uint8Array(bytes.reduce((n, b) => n + b.length, 0));
  let at = 0;
  for (const b of bytes) {
    out.set(b, at);
    at += b.length;
  }
  return out;
}

/** A stream object body: dictionary, data, `endstream`. */
export function streamObject(dict: string, data: Uint8Array): Uint8Array {
  return concat(`<< ${dict} /Length ${data.length} >>\nstream\n`, data, '\nendstream');
}

/**
 * A PDF written out object by object with a plain cross-reference table:
 * object 1 is the first of `objects`, and `trailer` is added to the trailer
 * dictionary. `prefix` is an earlier revision this one is appended to.
 */
export function writePdf(
  objects: (Uint8Array | string)[],
  options: { trailer?: string; firstNumber?: number; prefix?: Uint8Array; prev?: number } = {},
): Uint8Array {
  const first = options.firstNumber ?? 1;
  let out = options.prefix ?? concat('%PDF-1.7\n');
  const offsets: number[] = [];
  objects.forEach((body, i) => {
    offsets.push(out.length);
    out = concat(out, `${first + i} 0 obj\n`, body, '\nendobj\n');
  });
  const xref = out.length;
  const head = options.prefix ? '' : '0 1\n0000000000 65535 f \n';
  const rows = offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('');
  const prev = options.prev === undefined ? '' : ` /Prev ${options.prev}`;
  return concat(
    out,
    `xref\n${head}${first} ${objects.length}\n${rows}`,
    `trailer\n<< /Size ${first + objects.length} ${options.trailer ?? '/Root 1 0 R'}${prev} >>\n`,
    `startxref\n${xref}\n%%EOF\n`,
  );
}

/** Where the last `startxref` of a PDF points. */
export function startxrefOf(pdf: Uint8Array): number {
  const text = Buffer.from(pdf).toString('latin1');
  return Number(/startxref\s+(\d+)\s+%%EOF\s*$/.exec(text)![1]);
}

/**
 * A hand-written PDF with the given files attached. `key` is the name in the
 * tree of attached files; `filename` is the name in the file's own entry.
 */
export function pdfWithAttachments(
  files: { key: string; filename?: string; data: Uint8Array; dict?: string }[],
): Uint8Array {
  const names = files.map((f, i) => `(${f.key}) ${4 + i * 2} 0 R`).join(' ');
  const objects: (Uint8Array | string)[] = [
    `<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [${names}] >> >> >>`,
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>',
  ];
  files.forEach((f, i) => {
    const name = f.filename ?? f.key;
    objects.push(`<< /Type /Filespec /F (${name}) /UF (${name}) /EF << /F ${5 + i * 2} 0 R >> >>`);
    objects.push(streamObject(f.dict ?? '/Type /EmbeddedFile', f.data));
  });
  return writePdf(objects);
}
