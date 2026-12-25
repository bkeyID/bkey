// copyright © 2026 bkey inc. all rights reserved.

// The script inside bkey-doc-verify.html. It reads the chosen files with the
// File API, checks them in the page and writes the result as text. It makes
// no request, and the page's Content-Security-Policy would refuse one.
//
// Everything that comes from a file (its name, and every line of the result)
// is written with `textContent`. Nothing here parses text as HTML.

import { printable } from '../src/format.js';
import { check } from './check.js';

const byId = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const form = byId<HTMLFormElement>('form');
const signed = byId<HTMLInputElement>('signed');
const original = byId<HTMLInputElement>('original');
const expected = byId<HTMLTextAreaElement>('expected');
const button = byId<HTMLButtonElement>('check');
const output = byId<HTMLElement>('result');
const region = byId<HTMLElement>('result-region');

/** A result is never left on screen beside files it was not made from. */
function clear(): void {
  output.textContent = '';
  region.removeAttribute('data-status');
  region.hidden = true;
}

function chosenLine(input: HTMLInputElement): void {
  const file = input.files?.[0];
  byId(`${input.id}-chosen`).textContent = file ? `Chosen: ${printable(file.name)} (${file.size} bytes)` : '';
}

/** Checks are numbered: only the latest one started may touch the button, the busy mark or the result. */
let latest = 0;
/** Checks up to this number were started before an input changed: their result is not shown. */
let stale = 0;

async function runCheck(): Promise<void> {
  const mine = ++latest;
  clear();
  button.disabled = true;
  region.setAttribute('aria-busy', 'true');
  let outcome: Awaited<ReturnType<typeof check>> | undefined;
  try {
    outcome = await check({
      signed: signed.files?.[0] ?? null,
      original: original.files?.[0] ?? null,
      expected: expected.value,
    });
  } finally {
    // An earlier check that ends while a later one runs leaves all of this to the later one.
    if (mine === latest) {
      button.disabled = false;
      region.removeAttribute('aria-busy');
    }
  }
  if (mine !== latest || mine <= stale || !outcome) return;
  region.hidden = false;
  region.setAttribute('data-status', outcome.status);
  output.textContent = outcome.lines.join('\n');
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  void runCheck();
});

for (const input of [signed, original]) {
  input.addEventListener('change', () => {
    stale = latest;
    chosenLine(input);
    clear();
  });
  const zone = byId(`${input.id}-zone`);
  zone.addEventListener('dragover', (event) => {
    event.preventDefault();
    zone.classList.add('over');
  });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', (event) => {
    event.preventDefault();
    zone.classList.remove('over');
    const file = event.dataTransfer?.files[0];
    if (!file) return;
    // Into the file input itself, so there is one place that says what was chosen.
    const transfer = new DataTransfer();
    transfer.items.add(file);
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}
expected.addEventListener('input', () => {
  stale = latest;
  clear();
});

// A file dropped beside a zone must not make the browser open it in place of this page.
for (const type of ['dragover', 'drop']) {
  window.addEventListener(type, (event) => event.preventDefault());
}

document.documentElement.setAttribute('data-ready', 'true');
