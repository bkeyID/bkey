// copyright © 2026 bkey inc. all rights reserved.

// Builds dist/bkey-doc-verify.html: one file holding the checker, its
// dependencies, its style and nothing that is fetched. Run with
// `pnpm build:html`. The tests call `buildHtml` themselves, so they always
// check what the sources at hand produce.

import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
export const HTML_FILE = join(root, 'dist', 'bkey-doc-verify.html');

const sha256Base64 = (text) => createHash('sha256').update(text, 'utf8').digest('base64');
const escapeHtml = (text) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** The licence of a bundled dependency, read from the copy that was bundled. */
async function licenceOf(name) {
  const dir = join(root, 'node_modules', name);
  const { version } = JSON.parse(await readFile(join(dir, 'package.json'), 'utf8'));
  return `${name} ${version}\n\n${(await readFile(join(dir, 'LICENSE'), 'utf8')).trim()}`;
}

/** The whole page as one string, and the policy it carries. */
export async function buildHtml() {
  const bundle = await build({
    absWorkingDir: root,
    entryPoints: ['html/page.ts'],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    target: ['es2022'],
    // Names are kept as written, so a reader can follow what the page runs.
    // Only white space goes, and the comments with it: the dependencies'
    // comments cite web addresses, and the page should hold none.
    minifyWhitespace: true,
    lineLimit: 160,
    legalComments: 'none',
    charset: 'ascii',
    logLevel: 'silent',
  });
  const script = `\n${bundle.outputFiles[0].text}`;
  const style = `\n${await readFile(join(root, 'html', 'page.css'), 'utf8')}`;
  for (const [what, text] of [['script', script], ['style', style]]) {
    // Either would end the element early, or change how the rest is read.
    if (/<\/(script|style)|<!--/i.test(text)) throw new Error(`the ${what} holds text that cannot sit inside its element`);
  }
  // No source is allowed for anything, so the page cannot load or send
  // anything. The one script and the one style sheet are allowed by the
  // SHA-256 of their text, not by 'unsafe-inline': nothing else can run.
  const csp = [
    "default-src 'none'",
    `script-src 'sha256-${sha256Base64(script)}'`,
    `style-src 'sha256-${sha256Base64(style)}'`,
    "connect-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
  ].join('; ');
  const { version } = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
  const licenses = (await Promise.all(['@noble/curves', '@noble/hashes'].map(licenceOf))).join('\n\n');
  const values = { csp, style, script, version, licenses: escapeHtml(licenses) };
  const template = await readFile(join(root, 'html', 'template.html'), 'utf8');
  const html = template.replace(/\{\{(\w+)\}\}/g, (_, key) => {
    if (!(key in values)) throw new Error(`unknown placeholder ${key}`);
    return values[key];
  });
  return { html, csp, script, style };
}

/** Whether this file is what `node` was started with, whatever links the path given went through. */
function isEntryPoint() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  const at = process.argv.indexOf('--out');
  const target = at === -1 ? HTML_FILE : resolve(process.argv[at + 1] ?? '');
  const { html } = await buildHtml();
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, html);
  // Said only of what is on disk: a build that wrote nothing must not exit 0.
  const written = await readFile(target);
  if (written.length === 0 || !written.equals(Buffer.from(html))) {
    console.error(`build-html: ${target} was not written`);
    process.exit(1);
  }
  console.log(`${target}\n${written.length} bytes\nSHA-256 ${createHash('sha256').update(written).digest('hex')}`);
}
