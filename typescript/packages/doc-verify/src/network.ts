// copyright © 2026 bkey inc. all rights reserved.

/**
 * The only code in this package that makes a request. Nothing imports it for
 * you: `verifyPdf` reaches the network only through what you build here and
 * pass in.
 *
 * Looking a DID up tells the host you ask which DID you are checking, and
 * that host's answer is then trusted for "this key belongs to this DID". For
 * a `did:bkey` DID that host is BKey.
 */

import type { ServerKey } from './attestation.js';
import type { DidDocument, DidResolver } from './types.js';

/** BKey's production API. */
export const BKEY_API_URL = 'https://api.bkey.id';

export interface NetworkOptions {
  /** Where `did:bkey` DIDs and BKey's key set are read from. Default: BKey's production API. */
  bkeyApiUrl?: string;
  /** Default: the platform's `fetch`. */
  fetch?: typeof fetch;
  /** Default 10 seconds for one request. */
  timeoutMs?: number;
  /** Default 256 KiB for one answer. */
  maxBytes?: number;
}

function httpsUrl(raw: string): URL {
  const url = new URL(raw);
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new Error(`refusing to fetch ${url.origin}: not HTTPS`);
  }
  if (url.username || url.password) throw new Error('refusing to fetch a URL with credentials in it');
  return url;
}

/** GET a small JSON document. Null for 404; throws for anything else that is not 200. */
async function getJson(url: URL, options: NetworkOptions): Promise<unknown> {
  const doFetch = options.fetch ?? fetch;
  const maxBytes = options.maxBytes ?? 256 * 1024;
  const response = await doFetch(url, {
    method: 'GET',
    headers: { accept: 'application/json' },
    redirect: 'error',
    credentials: 'omit',
    signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
  });
  if (response.status === 404) return null;
  if (response.status !== 200) throw new Error(`${url.origin} answered ${response.status}`);
  const reader = response.body?.getReader();
  if (!reader) throw new Error(`${url.origin} sent no body`);
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      void reader.cancel().catch(() => {});
      throw new Error(`${url.origin} sent more than ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.length;
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
}

/** Where a DID's document is published, for the two methods this resolver knows. */
export function didDocumentUrl(did: string, bkeyApiUrl: string = BKEY_API_URL): URL {
  if (/^did:bkey:[A-Za-z0-9]+$/.test(did)) {
    return httpsUrl(`${bkeyApiUrl.replace(/\/+$/, '')}/v1/did/${did}`);
  }
  const web = /^did:web:([A-Za-z0-9.%:-]+)$/.exec(did);
  if (web) {
    // did:web: the host (a port written as %3A), then path segments split by ":".
    const [host, ...path] = web[1]!.split(':').map((part) => decodeURIComponent(part));
    if (!host || path.some((part) => part === '' || part === '.' || part === '..' || part.includes('/'))) {
      throw new Error(`not a did:web this resolver can read: ${did}`);
    }
    const tail = path.length > 0 ? `${path.map(encodeURIComponent).join('/')}/did.json` : '.well-known/did.json';
    const url = httpsUrl(`https://${host}/${tail}`);
    // The URL must go to the host the DID names and nowhere else. A port of
    // 443 written out is the same host. A host the URL parser rewrites any
    // other way (a name outside ASCII, for one) is refused: this resolver
    // does not decide which spelling the DID means.
    const named = host.toLowerCase();
    if (url.host !== named && `${url.host}:443` !== named) {
      throw new Error(`not a did:web this resolver can read: ${did}`);
    }
    return url;
  }
  throw new Error(`no HTTPS resolver for this DID method: ${did.split(':').slice(0, 2).join(':')}`);
}

/**
 * A `resolveDid` that reads `did:bkey` DIDs from BKey's API and `did:web`
 * DIDs from their own host, over HTTPS. Pass it to `verifyPdf` to check a
 * signer whose key their DID is not named after.
 */
export function httpsDidResolver(options: NetworkOptions = {}): DidResolver {
  return async (did) => {
    const document = await getJson(didDocumentUrl(did, options.bkeyApiUrl), options);
    return document as DidDocument | null;
  };
}

/**
 * BKey's published key set, for `serverKeys`: the keys that check BKey's
 * record of a signer who signed from an email link. Read from the API URL
 * you name (BKey's by default), never from a URL found in a PDF.
 */
export async function fetchBkeyServerKeys(options: NetworkOptions = {}): Promise<ServerKey[]> {
  const base = (options.bkeyApiUrl ?? BKEY_API_URL).replace(/\/+$/, '');
  const url = httpsUrl(`${base}/v1/approvals/server-jwks.json`);
  const set = (await getJson(url, options)) as { keys?: unknown } | null;
  if (!set || !Array.isArray(set.keys)) throw new Error(`${url.origin} published no key set`);
  return set.keys.filter(
    (key): key is ServerKey => typeof key === 'object' && key !== null && typeof (key as ServerKey).kty === 'string',
  );
}
