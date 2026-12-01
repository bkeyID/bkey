import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test as base, expect } from '@playwright/test';
import { createDemoServer } from '../demo/server.mjs';

const sitekey = `bkey_site_${'s'.repeat(43)}`;
const clientSecret = 'fixture-only-website-secret';
const pollToken = 'p'.repeat(43);
const submitPath = '/demo/api/siteverify/submit';

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return `http://127.0.0.1:${server.address().port}`;
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}

async function readJson(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks));
}

const test = base.extend({
  example: async ({}, use) => {
    const requests = new Map();
    const used = new Set();
    const verifyCalls = [];
    const outcomes = [];
    let origin;
    let release;
    const slowResponse = new Promise((resolve) => { release = resolve; });
    const fixture = createServer(async (req, res) => {
      const send = (status, body) => res.writeHead(status, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Headers': 'content-type, x-bkey-poll-token',
        'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
      }).end(JSON.stringify(body));
      if (req.method === 'OPTIONS') return send(204);
      if (req.url === '/v1/captcha/requests' && req.method === 'POST') {
        const body = await readJson(req);
        if (req.headers.origin !== origin || body.sitekey !== sitekey) return send(403);
        const requestId = randomUUID();
        const expiresAt = new Date(Date.now() + 60_000).toISOString();
        requests.set(requestId, { token: randomBytes(32).toString('base64url'), expiresAt });
        return send(201, {
          requestId, mode: 'human', expiresAt, pollToken,
          qrPayload: `https://bkey.id/verify?request_id=${requestId}`,
        });
      }
      const poll = /^\/v1\/captcha\/requests\/([^/]+)\/status$/.exec(req.url);
      if (poll && req.headers['x-bkey-poll-token'] === pollToken && requests.has(poll[1])) {
        return send(200, { requestId: poll[1], mode: 'human', status: 'approved', ...requests.get(poll[1]) });
      }
      if (req.url === '/v1/captcha/siteverify' && req.method === 'POST') {
        const body = await readJson(req);
        verifyCalls.push(body.response);
        if (body.clientSecret !== clientSecret || body.clientId !== 'fixture-client' || body.sitekey !== sitekey) {
          return send(401);
        }
        if (![...requests.values()].some(({ token }) => token === body.response)) return send(403);
        if (used.has(body.response)) return send(409);
        const outcome = outcomes.shift();
        if (outcome === 'expired') return send(410);
        used.add(body.response);
        if (outcome === 'lost') return res.destroy();
        if (outcome === 'slow') await slowResponse;
        return send(200, {
          success: true,
          hostname: outcome === 'wrong-host' ? 'other.example' : '127.0.0.1',
          mode: outcome === 'wrong-mode' ? 'age' : 'human',
        });
      }
      return send(404);
    });
    const apiOrigin = await listen(fixture);
    const demo = createDemoServer({
      BKEY_CAPTCHA_API_ORIGIN: apiOrigin,
      BKEY_CAPTCHA_SITEKEY: sitekey,
      BKEY_CAPTCHA_CLIENT_ID: 'fixture-client',
      BKEY_CAPTCHA_CLIENT_SECRET: clientSecret,
    });
    try {
      origin = await listen(demo);
      await use({ origin, outcomes, verifyCalls, release });
    } finally {
      release();
      await close(demo);
      await close(fixture);
    }
  },
});

async function approve(page) {
  await page.getByRole('checkbox').click();
  await expect(page.getByRole('button', { name: 'Submit operation' })).toBeEnabled();
}

function submit(page) {
  return Promise.all([
    page.waitForRequest((request) => request.url().endsWith(submitPath)),
    page.getByRole('button', { name: 'Submit operation' }).click(),
  ]).then(([request]) => request.postDataJSON());
}

test('requires server verification and returns the same receipt on retry', async ({ page, example }) => {
  const browserRequests = [];
  page.on('request', (request) => browserRequests.push(request));
  await page.goto(`${example.origin}/demo/siteverify.html`);
  await approve(page);
  expect(example.verifyCalls).toHaveLength(0);
  await expect(page.getByText(/Operation complete/)).toHaveCount(0);

  const payload = await submit(page);
  await expect(page.locator('#status')).toContainText('Operation complete');
  const receipt = await page.locator('#status').innerText();
  const retry = await page.request.post(`${example.origin}${submitPath}`, {
    headers: { Origin: example.origin },
    data: payload,
  });
  expect(retry.ok()).toBe(true);
  expect(receipt).toContain((await retry.json()).receipt);
  expect(example.verifyCalls).toEqual([payload.response]);
  expect(await page.content()).not.toContain(clientSecret);
  expect(browserRequests.some((request) => request.postData()?.includes(clientSecret))).toBe(false);
  expect(browserRequests.some((request) => request.url().endsWith('/v1/captcha/siteverify'))).toBe(false);
  const serverFile = await page.request.get(`${example.origin}/demo/server.mjs`);
  expect(serverFile.status()).toBe(404);
});

for (const outcome of ['expired', 'wrong-host', 'wrong-mode', 'lost']) {
  test(`requires a fresh CAPTCHA for the same operation after ${outcome}`, async ({ page, example }) => {
    example.outcomes.push(outcome);
    await page.goto(`${example.origin}/demo/siteverify.html`);
    await approve(page);
    const first = await submit(page);
    await expect(page.locator('#status')).toContainText('The operation is still pending');
    if (outcome === 'lost') {
      const replay = await page.request.post(`${example.origin}${submitPath}`, {
        headers: { Origin: example.origin },
        data: first,
      });
      expect(replay.status()).toBe(422);
      expect(await replay.json()).toEqual({ status: 'fresh_required' });
    }
    await page.getByRole('button', { name: 'Start a fresh check' }).click();
    await approve(page);
    const retry = await submit(page);
    await expect(page.locator('#status')).toContainText('Operation complete');
    expect(retry.operationId).toBe(first.operationId);
    expect(retry.response).not.toBe(first.response);
    const priorCalls = outcome === 'lost' ? [first.response, first.response] : [first.response];
    expect(example.verifyCalls).toEqual([...priorCalls, retry.response]);
  });
}

test('recovers the receipt when the browser loses the website response', async ({ page, example }) => {
  let receipt;
  await page.route(`${example.origin}${submitPath}`, async (route) => {
    const reply = await route.fetch();
    receipt = (await reply.json()).receipt;
    await route.abort();
  }, { times: 1 });
  await page.goto(`${example.origin}/demo/siteverify.html`);
  await approve(page);
  const first = await submit(page);
  const retry = page.getByRole('button', { name: 'Retry submission' });
  await expect(retry).toBeEnabled();
  await retry.click();
  await expect(page.locator('#status')).toHaveText(`Operation complete. Receipt: ${receipt}`);
  expect(example.verifyCalls).toEqual([first.response]);
});

test('verifies a simultaneous duplicate submission only once', async ({ page, example }) => {
  example.outcomes.push('slow');
  await page.goto(`${example.origin}/demo/siteverify.html`);
  await approve(page);
  const first = await submit(page);
  await expect.poll(() => example.verifyCalls.length).toBe(1);
  const duplicate = await page.request.post(`${example.origin}${submitPath}`, {
    headers: { Origin: example.origin },
    data: first,
  });
  expect(duplicate.status()).toBe(409);
  example.release();
  await expect(page.locator('#status')).toContainText('Operation complete');
  expect(example.verifyCalls).toEqual([first.response]);
});
