// Exercise the built package with a disposable loopback issuer. Fail if rotation
// loses either key during overlap, a refresh keeps a retired key, the default
// cache is bypassed, or a signature, issuer or audience check changes.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { setTimeout as delay } from 'node:timers/promises';

import { BKeyAuthError, verifyToken } from '@bkey/node';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

async function signer(kid, alg = 'EdDSA') {
  const { publicKey, privateKey } = await generateKeyPair(alg);
  return {
    jwk: { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' },
    issue: (claims) => new SignJWT(claims)
      .setProtectedHeader({ kid, alg })
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(privateKey),
  };
}

const first = await signer('first');
const next = await signer('next');
const other = await signer('other', 'ES256');
let keys = [first.jwk];
let reads = 0;
const server = createServer((req, res) => {
  if (req.method !== 'GET' || req.url !== '/oauth/jwks') return res.writeHead(404).end();
  reads++;
  res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ keys }));
});

const results = {};
async function check(name, token, options, expected = 'accepted') {
  if (expected === 'accepted') {
    const claims = await verifyToken(token, options);
    assert.equal(claims.sub, 'local-subject', name);
  } else {
    await assert.rejects(verifyToken(token, options),
      (error) => error instanceof BKeyAuthError && error.code === expected, name);
  }
  results[name] = expected;
}

server.listen(0, '127.0.0.1');
try {
  await once(server, 'listening');
  const issuer = 'http://127.0.0.1:' + server.address().port;
  const options = { issuer, audience: 'local-app' };
  const claims = { iss: issuer, aud: options.audience, sub: 'local-subject' };
  const original = await first.issue(claims);
  const replacement = await next.issue(claims);

  await check('initial', original, options);
  await check('cached', original, options);
  assert.equal(reads, 1, 'reuse the default cache');

  // A zero lifetime selects a separate fetcher and forces a refresh on each call.
  const refresh = { ...options, jwksCacheMaxAge: 0 };
  await check('before rotation', original, refresh);
  const overlap = [first.jwk, next.jwk];
  keys = overlap;
  await check('overlap first', original, refresh);
  await check('overlap next', replacement, refresh);
  keys = [next.jwk];
  await check('retired', original, refresh, 'jwks_fetch_failed');
  await check('after rotation', replacement, refresh);

  // Check a positive lifetime without resetting the cache or forcing a refresh.
  const shortCache = { ...options, jwksCacheMaxAge: 2 };
  const readsBeforeCacheFill = reads;
  keys = overlap;
  await check('expiry overlap', original, shortCache);
  keys = [next.jwk];
  const halfLifetimeMs = shortCache.jwksCacheMaxAge * 1000 / 2;
  await delay(halfLifetimeMs);
  await check('cached before expiry', original, shortCache);
  assert.equal(reads, readsBeforeCacheFill + 1, 'keep the cached key until expiry');

  await delay(halfLifetimeMs + 100);
  await check('retired after expiry', original, shortCache, 'jwks_fetch_failed');
  assert.equal(reads, readsBeforeCacheFill + 2, 'refresh the expired key set once');
  await check('replacement after expiry', replacement, shortCache);
  assert.equal(reads, readsBeforeCacheFill + 2, 'reuse the refreshed key set');

  // Change only the signature bytes of the local issuer's replacement token.
  const [header, payload, signature] = replacement.split('.');
  const signatureBytes = Buffer.from(signature, 'base64url');
  signatureBytes[0] ^= 1;
  const tokenWithBadSignature = [header, payload, signatureBytes.toString('base64url')].join('.');
  const wrongIssuer = await next.issue({ ...claims, iss: 'https://other.invalid' });
  const wrongAudience = await next.issue({ ...claims, aud: 'other-app' });
  const unsupported = await other.issue(claims);
  async function checkPolicy(source, config) {
    await check(source + ' valid', replacement, config);
    await check(source + ' changed signature', tokenWithBadSignature, config, 'invalid_signature');
    await check(source + ' issuer', wrongIssuer, config, 'invalid_issuer');
    await check(source + ' audience', wrongAudience, config, 'invalid_audience');
    await check(source + ' ES256', unsupported, config, 'invalid_signature');
  }

  const beforeInline = reads;
  const both = { ...options, jwks: { keys: overlap } };
  await check('inline overlap first', original, both);
  await check('inline overlap next', replacement, both);
  const inline = { ...options, jwks: { keys } };
  await check('inline retired', original, inline, 'jwks_fetch_failed');
  await checkPolicy('inline', inline);
  assert.equal(reads, beforeInline, 'inline verification must stay offline');

  // Publish the ES256 key so a missing key cannot explain the refusal.
  keys = [next.jwk, other.jwk];
  const beforeMixed = reads;
  await checkPolicy('remote', { ...options, jwksCacheMaxAge: 300 });
  assert.equal(reads, beforeMixed + 1, 'load the mixed key set once');
} finally {
  server.close();
  server.closeAllConnections();
}

function sha256(url) {
  return createHash('sha256').update(readFileSync(url)).digest('hex');
}

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
console.log(JSON.stringify({
  commit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
  package: pkg.name + '@' + pkg.version,
  runtime: process.version,
  issuer: 'loopback',
  commands: [
    'cd typescript',
    'pnpm install --frozen-lockfile',
    'pnpm --filter @bkey/node build',
    'node packages/node/e2e/issuer-rotation.mjs',
  ],
  jose: createRequire(import.meta.url)('jose/package.json').version,
  issuerScriptSha256: sha256(new URL(import.meta.url)),
  verifierSha256: Object.fromEntries(['index.js', 'verify.js', 'jwks.js', 'types.js'].map(
    file => [file, sha256(new URL('../dist/' + file, import.meta.url))],
  )),
  results,
}, null, 2));
