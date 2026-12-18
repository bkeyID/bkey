// Exercise the built package with a disposable loopback issuer. Fail if rotation
// loses either key during overlap, a refresh keeps a retired key, the default
// cache is bypassed, or a signature, issuer or audience check changes.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';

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
  keys = [first.jwk, next.jwk];
  await check('overlap first', original, refresh);
  await check('overlap next', replacement, refresh);
  keys = [next.jwk];
  await check('retired', original, refresh, 'jwks_fetch_failed');
  await check('after rotation', replacement, refresh);

  const wrongIssuer = await next.issue({ ...claims, iss: 'https://other.invalid' });
  const wrongAudience = await next.issue({ ...claims, aud: 'other-app' });
  const unsupported = await other.issue(claims);
  const inline = { ...options, jwks: { keys } };
  const beforeInline = reads;
  await check('inline valid', replacement, inline);
  await check('inline retired', original, inline, 'jwks_fetch_failed');
  await check('inline ES256', unsupported, inline, 'invalid_signature');
  await check('inline issuer', wrongIssuer, inline, 'invalid_issuer');
  await check('inline audience', wrongAudience, inline, 'invalid_audience');
  assert.equal(reads, beforeInline, 'inline verification must stay offline');

  // Publish the ES256 key so a missing key cannot explain the refusal.
  keys = [next.jwk, other.jwk];
  const mixed = { ...options, jwksCacheMaxAge: 300 };
  const beforeMixed = reads;
  await check('remote valid', replacement, mixed);
  assert.equal(reads, beforeMixed + 1, 'load the mixed key set');
  await check('remote issuer', wrongIssuer, mixed, 'invalid_issuer');
  await check('remote audience', wrongAudience, mixed, 'invalid_audience');
  await check('remote ES256', unsupported, mixed, 'invalid_signature');
} finally {
  server.close();
  server.closeAllConnections();
}

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
console.log(JSON.stringify({
  commit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
  package: pkg.name + '@' + pkg.version,
  runtime: process.version,
  issuer: 'loopback',
  issuerScriptSha256: createHash('sha256').update(readFileSync(new URL(import.meta.url))).digest('hex'),
  results,
}, null, 2));
