// copyright © 2026 bkey inc. all rights reserved.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_MAX_PDF_BYTES } from '../src/extract.js';
// @ts-expect-error a plain script with no types of its own
import { buildHtml } from '../scripts/build-html.mjs';
import { cases, commandOutput, type Case } from './cases.js';
import { check, expectedSignersOf, MESSAGES, type ChosenFile } from './check.js';

const file = (f: { name: string; bytes: Uint8Array }): ChosenFile => ({
  name: f.name,
  size: f.bytes.length,
  arrayBuffer: async () => f.bytes.slice().buffer,
});

let html: string;
let all: Case[];
beforeAll(async () => {
  ({ html } = (await buildHtml()) as { html: string });
  all = await cases();
});

const between = (open: RegExp, close: string) => {
  const start = open.exec(html)!;
  const from = start.index + start[0].length;
  return html.slice(from, html.indexOf(close, from));
};

describe('the built bkey-doc-verify.html', () => {
  it('is one file: one inline script, one inline style, nothing loaded from anywhere', () => {
    expect(html.match(/<script\b/gi)).toHaveLength(1);
    expect(html.match(/<style\b/gi)).toHaveLength(1);
        const markup = html.replace(between(/<script>/, '</script>'), '');
    for (const loads of [/<script[^>]+src/i, /<link\b/i, /\ssrc\s*=/i, /\shref\s*=/i, /\saction\s*=/i, /<(img|iframe|object|embed|video|audio|source|base|a)\b/i, /\sstyle\s*=/i, /\son[a-z]+\s*=/i]) {
      expect(loads.test(markup), String(loads)).toBe(false);
    }
    expect(between(/<style>/, '</style>')).not.toMatch(/url\(|@import|@font-face/i);
  });

  it('holds no web address but the one in a licence it must carry, as text', () => {
    const addresses = html.match(/(https?|wss?|ftp):\/\/[^\s"'<>)]*/gi) ?? [];
    expect([...new Set(addresses)]).toEqual(['https://paulmillr.com']);
    // Both are in the licence text, inside its <pre>: not a link, not in the script.
    const licences = between(/<pre>/, '</pre>');
    expect(licences.match(/https?:\/\//g)).toHaveLength(addresses.length);
    expect(/["'(=]\/\/[a-z0-9]/i.test(html)).toBe(false);
  });

  it('holds nothing that makes a request, and nothing that reads text as HTML', () => {
    const script = between(/<script>/, '</script>');
    expect(script.length).toBeGreaterThan(50_000);
    for (const word of ['XMLHttpRequest', 'WebSocket', 'EventSource', 'sendBeacon', 'importScripts', 'serviceWorker', 'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'import(', 'localStorage', 'sessionStorage', 'indexedDB', 'document.cookie', 'window.open', 'location.']) {
      expect(script.includes(word), word).toBe(false);
    }
    // "fetched" is a word in one line of the result's text; a call is not there.
    expect(/\bfetch\b\s*[(.`]|[.\s]fetch\b/.test(script)).toBe(false);
    // The command's own online code is not in the page.
    expect(/httpsDidResolver|fetchBkeyServerKeys|didDocumentUrl/.test(script)).toBe(false);
    expect(script.includes('textContent')).toBe(true);
  });

  it('carries a policy that allows no source at all, and its one script and style only by their hash', () => {
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)![1]!;
    const hash = (text: string) => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;
    expect(csp.split('; ')).toEqual([
      "default-src 'none'",
      `script-src ${hash(between(/<script>/, '</script>'))}`,
      `style-src ${hash(between(/<style>/, '</style>'))}`,
      "connect-src 'none'",
      "form-action 'none'",
      "base-uri 'none'",
    ]);
    expect(csp).not.toMatch(/unsafe|\*|https?:|data:|blob:/);
    // Before anything that could load: a policy only binds what comes after it.
    expect(html.indexOf('Content-Security-Policy')).toBeLessThan(html.indexOf('<style>'));
  });

  it('is the same file every time it is built', async () => {
    expect(((await buildHtml()) as { html: string }).html === html).toBe(true);
  });
});

describe('scripts/build-html.mjs, run as a command', () => {
  it('writes the file when started through a linked folder, and exits 0 only having written it', () => {
    const dir = mkdtempSync(join(tmpdir(), 'bkey-doc-verify-build-'));
    try {
      // The package reached by another path, as /tmp reaches /private/tmp on a Mac.
      const link = join(dir, 'linked');
      symlinkSync(fileURLToPath(new URL('..', import.meta.url)), link, 'dir');
      const target = join(dir, 'out', 'page.html');
      const run = spawnSync(process.execPath, [join(link, 'scripts', 'build-html.mjs'), '--out', target], { encoding: 'utf8' });
      expect([run.status, run.stderr]).toEqual([0, '']);
      const written = readFileSync(target, 'utf8');
      expect(written === html).toBe(true);
      expect(run.stdout).toContain(`SHA-256 ${createHash('sha256').update(written).digest('hex')}`);
      // Somewhere it cannot write: not a silent 0.
      const refused = spawnSync(process.execPath, [join(link, 'scripts', 'build-html.mjs'), '--out', join(target, 'under-a-file.html')], { encoding: 'utf8' });
      expect(refused.status).not.toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);
});

describe('what the page does with the chosen files', () => {
  it('says exactly what the command prints, for every case', async () => {
    expect(all.length).toBeGreaterThanOrEqual(8);
    for (const c of all) {
      const { lines } = await check({ signed: file(c.signed), original: c.original ? file(c.original) : null, expected: (c.expected ?? []).join('\n') });
      const command = await commandOutput(c);
      expect(lines, c.name).toEqual(command);
      expect(lines[0], c.name).toBe(c.firstLine);
    }
  });

  it('never calls a forgery made with a fresh key more than "valid for these keys"', async () => {
    const forgery = all.find((c) => c.name === 'forgery with a fresh key')!;
    const { lines, status } = await check({ signed: file(forgery.signed), original: file(forgery.original!), expected: '' });
    expect(status).toBe('valid');
    expect(lines.slice(0, 2)).toEqual([
      'forged-signed.pdf: VALID for these keys',
      '  Not confirmed: that BKey issued this file, or who holds each key. Compare each DID with one the signer gave you, or pass --signer.',
    ]);
    expect(lines.join('\n')).toMatch(/Not checked:[^]*That BKey issued this file\./);
  });

  it('does not read a file over the limit', async () => {
    let read = 0;
    const big: ChosenFile = { name: 'big.pdf', size: DEFAULT_MAX_PDF_BYTES + 1, arrayBuffer: async () => (read++, new ArrayBuffer(0)) };
    const small = file(all[0]!.signed);
    const tooLarge = await check({ signed: big, original: null, expected: 'did:bkey:z6MkExpected' });
    expect(tooLarge.status).toBe('unverifiable');
    expect(tooLarge.lines[0]).toBe('big.pdf: UNVERIFIABLE (pdf_too_large)');
    expect(tooLarge.lines[1]).toBe(`  The file is over ${DEFAULT_MAX_PDF_BYTES} bytes and was not read.`);
    expect(await check({ signed: small, original: big, expected: '' })).toEqual({ lines: [MESSAGES.originalTooLarge('big.pdf')], status: 'error' });
    expect(read).toBe(0);
    // At the limit exactly, it is read.
    await check({ signed: { ...big, size: DEFAULT_MAX_PDF_BYTES }, original: null, expected: '' });
    expect(read).toBe(1);
  });

  it('refuses before checking when there is no file, a file cannot be read, or an expected signer is not a DID', async () => {
    const small = file(all[0]!.signed);
    const broken: ChosenFile = { name: 'gone‮.pdf', size: 10, arrayBuffer: async () => Promise.reject(new Error('gone')) };
    expect(await check({ signed: null, original: null, expected: '' })).toEqual({ lines: [MESSAGES.noFile], status: 'error' });
    expect(await check({ signed: broken, original: null, expected: '' })).toEqual({ lines: ['Cannot read gone?.pdf'], status: 'error' });
    expect(await check({ signed: small, original: broken, expected: '' })).toEqual({ lines: ['Cannot read gone?.pdf'], status: 'error' });
    expect(await check({ signed: small, original: null, expected: 'anna@example.com' })).toEqual({ lines: [MESSAGES.notDid], status: 'error' });
    expect(expectedSignersOf(' \n ')).toBeUndefined();
    expect(expectedSignersOf('did:a:b\n did:c:d, did:e:f ')).toEqual(['did:a:b', 'did:c:d', 'did:e:f']);
  });
});
