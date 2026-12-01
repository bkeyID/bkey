import { randomUUID } from 'node:crypto';

const prefix = '/demo/api/siteverify/';
const hostname = '127.0.0.1';
const operationLifetimeMs = 15 * 60_000;

function send(res, status, body) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
  }).end(JSON.stringify(body));
}

async function readSubmission(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 2048) throw new Error('Submission is too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks));
}

export function createSiteverifyExample(env) {
  const {
    BKEY_CAPTCHA_API_ORIGIN: origin,
    BKEY_CAPTCHA_SITEKEY: sitekey,
    BKEY_CAPTCHA_CLIENT_ID: clientId,
    BKEY_CAPTCHA_CLIENT_SECRET: clientSecret,
  } = env;
  if (!origin && !sitekey && !clientId && !clientSecret) {
    return (_req, res) => send(res, 503, { status: 'unavailable' });
  }
  if (!origin || !/^bkey_site_[A-Za-z0-9_-]{43}$/.test(sitekey ?? '') || !clientId || !clientSecret) {
    throw new Error('Set the API origin, human sitekey, client ID, and client secret for this example.');
  }
  const api = URL.parse(origin);
  const local = api && ['localhost', hostname, '[::1]'].includes(api.hostname);
  if (!api || api.origin !== origin || (api.protocol !== 'https:' && !(api.protocol === 'http:' && local))) {
    throw new Error('Use an HTTPS API origin or a loopback HTTP origin without a trailing slash.');
  }

  const operations = new Map();
  return async (req, res, path) => {
    const host = `${hostname}:${req.socket.localPort}`;
    if (req.headers.host !== host) return send(res, 403, { status: 'forbidden' });
    if (req.method === 'GET' && path === `${prefix}config`) {
      return send(res, 200, { apiOrigin: api.origin, sitekey });
    }
    if (req.method !== 'POST' || req.headers.origin !== `http://${host}`) {
      return send(res, 403, { status: 'forbidden' });
    }
    if (path === `${prefix}operations`) {
      const now = Date.now();
      for (const [id, operation] of operations) {
        if (operation.expiresAt <= now && !operation.verifying) operations.delete(id);
      }
      if (operations.size >= 256) return send(res, 503, { status: 'unavailable' });
      const operationId = randomUUID();
      operations.set(operationId, { expiresAt: now + operationLifetimeMs, verifying: false, receipt: null });
      return send(res, 201, { operationId });
    }
    if (path !== `${prefix}submit`) return send(res, 404, { status: 'not_found' });

    let submission;
    try {
      submission = await readSubmission(req);
    } catch {
      return send(res, 400, { status: 'invalid_submission' });
    }
    const operation = operations.get(submission?.operationId);
    if (!operation || operation.expiresAt <= Date.now()) {
      return send(res, 404, { status: 'operation_unknown' });
    }
    if (operation.receipt) return send(res, 200, { status: 'complete', receipt: operation.receipt });
    if (operation.verifying) return send(res, 409, { status: 'pending' });
    const response = submission?.response;
    if (typeof response !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(response)) {
      return send(res, 400, { status: 'fresh_required' });
    }

    operation.verifying = true;
    try {
      const result = await fetch(new URL('/v1/captcha/siteverify', api), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sitekey, clientId, clientSecret, response }),
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      if (result.status !== 200) {
        await result.body?.cancel();
        return send(res, 422, { status: 'fresh_required' });
      }
      const claim = await result.json();
      if (claim?.success !== true || claim.mode !== 'human' || claim.hostname !== hostname) {
        return send(res, 422, { status: 'fresh_required' });
      }

      // Issuing a receipt is the protected action in this example.
      operation.receipt = randomUUID();
      return send(res, 200, { status: 'complete', receipt: operation.receipt });
    } catch {
      // Bkey may have consumed the token. The operation is still pending.
      return send(res, 503, { status: 'fresh_required' });
    } finally {
      operation.verifying = false;
    }
  };
}
