// copyright © 2026 bkey inc. all rights reserved.

// Opens the built page from disk in a real browser with the network off, and
// holds what it shows to what the command prints for the same files.
//
// The browser is Playwright's Chromium when it is installed (CI installs it),
// otherwise the Chrome on this machine. With neither, these tests fail: they
// are never skipped.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
// @ts-expect-error a plain script with no types of its own
import { buildHtml } from '../scripts/build-html.mjs';
import { cases, commandOutput, HTML_IN_NAMES, type Case } from './cases.js';

const shots = process.env.BKEY_DOC_VERIFY_SCREENSHOTS;

let dir: string;
let url: string;
let browser: Browser;
let context: BrowserContext;
let all: Case[];
/** Every request any page made, other than loading the file itself. */
const requests: string[] = [];

let launched = '';
async function launch(): Promise<Browser> {
  try {
    const own = await chromium.launch();
    launched = "Playwright's Chromium";
    return own;
  } catch {
    launched = 'the Chrome installed on this machine';
    return chromium.launch({ channel: 'chrome' });
  }
}

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'bkey-doc-verify-html-'));
  const { html } = (await buildHtml()) as { html: string };
  writeFileSync(join(dir, 'bkey-doc-verify.html'), html);
  url = pathToFileURL(join(dir, 'bkey-doc-verify.html')).href;
  all = await cases();
  for (const c of all) {
    // One folder for each case: two cases may use one file name for different bytes.
    mkdirSync(join(dir, String(all.indexOf(c))));
    for (const f of [c.signed, c.original]) if (f) writeFileSync(pathOf(c, f), f.bytes);
  }
  browser = await launch();
  console.log(`browser: ${launched}, version ${browser.version()}; page: ${url}`);
  context = await browser.newContext({ offline: true });
  context.on('request', (request) => {
    if (request.url() !== url) requests.push(request.url());
  });
}, 60_000);

afterAll(async () => {
  await browser?.close();
  rmSync(dir, { recursive: true, force: true });
});

const pathOf = (c: Case, f: { name: string }) => join(dir, String(all.indexOf(c)), f.name);

async function open(): Promise<{ page: Page; errors: string[] }> {
  const page = await context.newPage();
  const errors: string[] = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  await page.goto(url);
  expect(new URL(page.url()).protocol).toBe('file:');
  await page.waitForSelector('html[data-ready="true"]');
  return { page, errors };
}

async function runCase(page: Page, c: Case): Promise<string> {
  await page.setInputFiles('#signed', pathOf(c, c.signed));
  await page.setInputFiles('#original', c.original ? pathOf(c, c.original) : []);
  await page.fill('#expected', (c.expected ?? []).join('\n'));
  await page.click('#check');
  await page.waitForSelector('#result-region[data-status]');
  return (await page.textContent('#result'))!;
}

describe('bkey-doc-verify.html, opened from disk in a browser with the network off', () => {
  it('shows exactly what the command prints: valid, tampered, a fresh-key forgery, and the rest', async () => {
    const { page, errors } = await open();
    expect(all.map((c) => c.name)).toEqual(
      expect.arrayContaining(['valid', 'tampered: the signed text was changed', 'forgery with a fresh key', 'forgery with a fresh key, the real signer named']),
    );
    for (const c of all) {
      const text = await runCase(page, c);
      const command = await commandOutput(c);
      expect(text, c.name).toBe(command.join('\n'));
      expect(text.split('\n')[0], c.name).toBe(c.firstLine);
      expect(await page.getAttribute('#result-region', 'data-status'), c.name).toBe(c.firstLine.includes('INVALID') ? 'invalid' : c.firstLine.includes('UNVERIFIABLE') ? 'unverifiable' : 'valid');
      if (shots) {
        mkdirSync(shots, { recursive: true });
        await page.screenshot({ path: join(shots, `${all.indexOf(c)}-${c.name.replace(/[^a-z]+/gi, '-')}.png`), fullPage: true });
      }
    }
    expect(errors).toEqual([]);
    await page.close();
  }, 120_000);

  it('writes names, answers and DIDs that are HTML as text, and makes no element from them', async () => {
    const { page, errors } = await open();
    const hostile = all.find((c) => c.name === 'names that are HTML')!;
    const before = await page.evaluate(() => document.querySelectorAll('*').length);
    const text = await runCase(page, hostile);
    expect(text).toContain(`<b>${HTML_IN_NAMES}</b>: <script>window.__xss=1</script>${HTML_IN_NAMES}`);
    expect(text).toContain(`  2. did:bkey:${HTML_IN_NAMES.replaceAll(' ', '\u00a0')}: unverifiable`);
    expect(text).toContain(`${HTML_IN_NAMES}.pdf: `);
    expect(await page.textContent('#signed-chosen')).toContain(`Chosen: ${HTML_IN_NAMES}.pdf (`);
    expect(
      await page.evaluate(() => ({
        ran: (window as unknown as { __xss?: number }).__xss ?? null,
        inResult: document.getElementById('result')!.childElementCount,
        inChosen: document.getElementById('signed-chosen')!.childElementCount,
        made: document.querySelectorAll('img, b, script').length,
        all: document.querySelectorAll('*').length,
      })),
    ).toEqual({ ran: null, inResult: 0, inChosen: 0, made: 1, all: before });
    expect(errors).toEqual([]);
    await page.close();
  }, 60_000);

  it('takes a dropped file, announces the result in a live region, and clears it when the files change', async () => {
    const { page } = await open();
    const valid = all.find((c) => c.name === 'valid')!;
    expect(await page.isHidden('#result-region')).toBe(true);
    expect(await page.evaluate(() => {
      const region = document.getElementById('result-region')!;
      return [region.getAttribute('role'), region.getAttribute('aria-live'), document.querySelector('label[for="signed"]')?.textContent, document.querySelector('label[for="original"]')?.textContent, document.querySelector('label[for="expected"]')?.textContent];
    })).toEqual(['status', 'polite', 'Signed PDF', 'Original PDF (optional)', 'DIDs you expect to have signed (optional)']);

    // Nothing chosen: a message, not a result.
    await page.click('#check');
    await page.waitForSelector('#result-region[data-status="error"]');
    expect(await page.textContent('#result')).toBe('Choose the signed PDF to check.');

    // Dropped on the zones, as a person would.
    for (const [zone, f] of [['#signed-zone', valid.signed], ['#original-zone', valid.original!]] as const) {
      const transfer = await page.evaluateHandle(
        ({ name, bytes }) => {
          const data = new DataTransfer();
          data.items.add(new File([new Uint8Array(bytes)], name, { type: 'application/pdf' }));
          return data;
        },
        { name: f.name, bytes: [...f.bytes] },
      );
      await page.dispatchEvent(zone, 'drop', { dataTransfer: transfer });
    }
    expect(await page.isHidden('#result-region')).toBe(true);
    // With the keyboard alone: focus the button and press Enter.
    await page.focus('#check');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#result-region[data-status="valid"]');
    expect(await page.textContent('#result')).toBe((await commandOutput(valid)).join('\n'));

    // A result never stays beside inputs it was not made from.
    await page.fill('#expected', 'did:bkey:z6MkSomeoneElse');
    expect(await page.isHidden('#result-region')).toBe(true);
    expect(await page.textContent('#result')).toBe('');
    await page.close();
  }, 60_000);

  it('leaves the button disabled and the region busy until the latest check ends, when an earlier one ends first', async () => {
    const { page, errors } = await open();
    const valid = all.find((c) => c.name === 'valid')!;
    await page.setInputFiles('#signed', pathOf(valid, valid.signed));
    // Each read of a file now waits until the test lets it go, in the order the reads began.
    await page.evaluate(() => {
      const gates: (() => void)[] = [];
      (window as unknown as { __gates: (() => void)[] }).__gates = gates;
      const read = File.prototype.arrayBuffer;
      File.prototype.arrayBuffer = async function (this: File) {
        await new Promise<void>((resolve) => gates.push(resolve));
        return read.call(this);
      };
    });
    const state = () =>
      page.evaluate(() => ({
        disabled: (document.getElementById('check') as HTMLButtonElement).disabled,
        busy: document.getElementById('result-region')!.getAttribute('aria-busy'),
        text: document.getElementById('result')!.textContent,
        waiting: (window as unknown as { __gates: unknown[] }).__gates.length,
      }));
    const release = (index: number) =>
      page.evaluate(async (i) => {
        (window as unknown as { __gates: (() => void)[] }).__gates[i]!();
        // Let the check that was waiting run to its end.
        await new Promise((resolve) => setTimeout(resolve, 300));
      }, index);

    await page.click('#check');
    // The button is disabled, so the second check is started as a script would.
    await page.evaluate(() => (document.getElementById('form') as HTMLFormElement).requestSubmit());
    await page.waitForFunction(() => (window as unknown as { __gates: unknown[] }).__gates.length === 2);
    expect(await state()).toEqual({ disabled: true, busy: 'true', text: '', waiting: 2 });

    await release(0);
    expect(await state()).toEqual({ disabled: true, busy: 'true', text: '', waiting: 2 });

    await release(1);
    await page.waitForSelector('#result-region[data-status="unverifiable"]');
    const done = await state();
    expect([done.disabled, done.busy]).toEqual([false, null]);
    expect(done.text).toBe((await commandOutput(all.find((c) => c.name === 'no original')!)).join('\n'));

    // A check that an input change overtook frees the button and shows nothing.
    await page.click('#check');
    await page.waitForFunction(() => (window as unknown as { __gates: unknown[] }).__gates.length === 3);
    await page.fill('#expected', 'did:bkey:z6MkSomeoneElse');
    await release(2);
    expect(await state()).toEqual({ disabled: false, busy: null, text: '', waiting: 3 });
    expect(await page.isHidden('#result-region')).toBe(true);
    expect(errors).toEqual([]);
    await page.close();
  }, 60_000);

  it('made no request at all', () => {
    expect(requests).toEqual([]);
  });
});

describe('the policy in the page, with the network on', () => {
  let server: Server;
  /** What reached the server; the browser's own request for a favicon aside. */
  const hits: string[] = [];
  let origin: string;
  beforeAll(async () => {
    server = createServer((req, res) => {
      if (req.url !== '/favicon.ico') hits.push(req.url ?? '');
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.end('ok');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });
  afterAll(() => new Promise((resolve) => server.close(resolve)));

  it('refuses a request, an image, a script and an inline handler that code in the page tries', async () => {
    const online = await browser.newContext();
    try {
      // The server is reachable from this browser.
      const plain = await online.newPage();
      await plain.goto(`${origin}/control`);
      expect(await plain.textContent('body')).toBe('ok');
      expect(hits).toEqual(['/control']);

      const page = await online.newPage();
      await page.goto(url);
      await page.waitForSelector('html[data-ready="true"]');
      const outcome = await page.evaluate(async (o) => {
        const blocked: string[] = [];
        document.addEventListener('securitypolicyviolation', (e) => blocked.push(e.effectiveDirective));
        const fetched = await fetch(`${o}/fetch`).then(() => 'sent', () => 'refused');
        const img = document.createElement('img');
        img.src = `${o}/img`;
        const script = document.createElement('script');
        script.src = `${o}/script`;
        const inline = document.createElement('script');
        inline.textContent = 'window.__inline = 1';
        const handler = document.createElement('div');
        handler.setAttribute('onclick', 'window.__handler = 1');
        document.body.append(img, script, inline, handler);
        handler.click();
        await new Promise((resolve) => setTimeout(resolve, 500));
        const w = window as unknown as Record<string, unknown>;
        return { fetched, inline: w.__inline ?? null, handler: w.__handler ?? null, blocked: [...new Set(blocked)].sort() };
      }, origin);
      expect(outcome).toEqual({ fetched: 'refused', inline: null, handler: null, blocked: ['connect-src', 'img-src', 'script-src-attr', 'script-src-elem'] });
      // Refused by the policy, as the violations above say, and nothing arrived.
      expect(hits).toEqual(['/control']);
    } finally {
      await online.close();
    }
  }, 60_000);
});
