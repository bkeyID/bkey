// copyright © 2026 bkey inc. all rights reserved.

import { describe, expect, it, vi } from 'vitest';
import { ed25519Key } from '../test/keys.js';
import { proofOf, sha256, signerEntry } from '../test/proofs.js';
import { blankPdf, pdfWithProof } from '../test/support.js';
import { BKEY_API_URL, didDocumentUrl, fetchBkeyServerKeys, httpsDidResolver } from './network.js';
import { verifyPdf } from './verify.js';

const DID = 'did:bkey:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';

/** A stand-in for fetch that answers from a table and records what it was asked. */
function fakeFetch(answers: Record<string, { status?: number; body: string }>) {
  const calls: { url: string; init: RequestInit }[] = [];
  const impl = async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = String(input);
    calls.push({ url, init });
    const answer = answers[url];
    if (!answer) throw new TypeError('fetch failed');
    return new Response(answer.body, { status: answer.status ?? 200 });
  };
  return { fetch: impl as typeof fetch, calls };
}

describe('didDocumentUrl', () => {
  it('reads did:bkey from the BKey API and did:web from its own host', () => {
    expect(BKEY_API_URL).toBe('https://api.bkey.id');
    expect(String(didDocumentUrl(DID))).toBe(`https://api.bkey.id/v1/did/${DID}`);
    expect(String(didDocumentUrl(DID, 'https://api.staging.example/'))).toBe(`https://api.staging.example/v1/did/${DID}`);
    expect(String(didDocumentUrl('did:web:example.com'))).toBe('https://example.com/.well-known/did.json');
    expect(String(didDocumentUrl('did:web:example.com:user:alice'))).toBe('https://example.com/user/alice/did.json');
    expect(String(didDocumentUrl('did:web:example.com%3A8443'))).toBe('https://example.com:8443/.well-known/did.json');
    // The default port written out is the same host.
    expect(String(didDocumentUrl('did:web:example.com%3A443'))).toBe('https://example.com/.well-known/did.json');
    expect(String(didDocumentUrl('did:web:Example.com%3A443:user'))).toBe('https://example.com/user/did.json');
  });

  it('refuses a DID that would take the request somewhere else', () => {
    const refused = [
      'did:bkey:../../oauth/token',
      'did:bkey:z6Mk?x=1',
      'did:web:example.com:..:admin',
      'did:web:example.com:a%2Fb',
      'did:web:user@example.com',
      'did:web:example.com%2Fpath',
      // Hosts the URL parser would rewrite: not this resolver's to decide.
      'did:web:example.com%3A443%3A443',
      'did:web:b%C3%BCcher.example',
      'did:web:',
      'did:ion:abc',
      'not a did',
    ];
    for (const did of refused) expect(() => didDocumentUrl(did), did).toThrow();
    expect(() => didDocumentUrl(DID, 'http://api.example')).toThrow(/HTTPS/);
    expect(() => didDocumentUrl(DID, 'https://user:pass@api.example')).toThrow();
    expect(String(didDocumentUrl(DID, 'http://localhost:3000'))).toBe(`http://localhost:3000/v1/did/${DID}`);
  });
});

describe('httpsDidResolver', () => {
  const url = `https://api.bkey.id/v1/did/${DID}`;

  it('returns the document, sends no credentials and follows no redirect', async () => {
    const net = fakeFetch({ [url]: { body: JSON.stringify({ id: DID }) } });
    expect(await httpsDidResolver({ fetch: net.fetch })(DID)).toEqual({ id: DID });
    expect(net.calls).toHaveLength(1);
    expect(net.calls[0]!.init).toMatchObject({ method: 'GET', redirect: 'error', credentials: 'omit' });
    expect(net.calls[0]!.init.signal).toBeInstanceOf(AbortSignal);
  });

  it('returns null for 404 and throws for anything else it cannot read', async () => {
    const resolve = (answer: { status?: number; body: string }, maxBytes?: number) =>
      httpsDidResolver({ fetch: fakeFetch({ [url]: answer }).fetch, maxBytes })(DID);
    expect(await resolve({ status: 404, body: '{}' })).toBeNull();
    await expect(resolve({ status: 500, body: '{}' })).rejects.toThrow(/500/);
    await expect(resolve({ body: '<html>' })).rejects.toThrow();
    await expect(resolve({ body: JSON.stringify({ id: DID, pad: 'x'.repeat(5000) }) }, 1000)).rejects.toThrow(/more than 1000/);
    await expect(httpsDidResolver({ fetch: fakeFetch({}).fetch })(DID)).rejects.toThrow();
  });

  it('lets verifyPdf check a signer whose DID is not named after their key', async () => {
    const original = await blankPdf();
    const key = ed25519Key();
    const entry = signerEntry({ key, did: DID, documentHash: sha256(original) });
    const pdf = await pdfWithProof(proofOf(sha256(original), [entry]), { original });
    const document = {
      id: DID,
      verificationMethod: [{ id: `${DID}#key-0`, publicKeyMultibase: key.publicKeyMultibase }],
      assertionMethod: [`${DID}#key-0`],
    };
    const net = fakeFetch({ [url]: { body: JSON.stringify(document) } });
    const result = await verifyPdf(pdf, { original, resolveDid: httpsDidResolver({ fetch: net.fetch }) });
    expect(result).toMatchObject({ status: 'valid', signers: [{ keyBinding: 'resolved' }] });
    expect(net.calls.map((c) => c.url)).toEqual([url]);

    const down = await verifyPdf(pdf, { original, resolveDid: httpsDidResolver({ fetch: fakeFetch({}).fetch }) });
    expect(down).toMatchObject({ status: 'unverifiable', reason: 'did_resolution_failed' });
  });

  it('is not reached unless it is passed in', async () => {
    const original = await blankPdf();
    const entry = signerEntry({ key: ed25519Key(), did: DID, documentHash: sha256(original) });
    const pdf = await pdfWithProof(proofOf(sha256(original), [entry]), { original });
    const spy = vi.fn(() => Promise.reject(new Error('no network')));
    vi.stubGlobal('fetch', spy);
    try {
      expect((await verifyPdf(pdf, { original })).reason).toBe('did_resolution_required');
      expect(spy).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('fetchBkeyServerKeys', () => {
  const url = 'https://api.bkey.id/v1/approvals/server-jwks.json';

  it("reads BKey's key set from the API it is told to, and nowhere else", async () => {
    const keys = [{ kty: 'RSA', kid: 'a', n: 'AQAB', e: 'AQAB' }, 'junk', { kid: 'no-kty' }];
    const net = fakeFetch({ [url]: { body: JSON.stringify({ keys }) } });
    expect(await fetchBkeyServerKeys({ fetch: net.fetch })).toEqual([keys[0]]);
    expect(net.calls.map((c) => c.url)).toEqual([url]);
  });

  it('throws when there is no key set to read', async () => {
    await expect(fetchBkeyServerKeys({ fetch: fakeFetch({ [url]: { body: '{}' } }).fetch })).rejects.toThrow(/no key set/);
    await expect(fetchBkeyServerKeys({ fetch: fakeFetch({ [url]: { status: 404, body: '' } }).fetch })).rejects.toThrow(/no key set/);
    await expect(fetchBkeyServerKeys({ bkeyApiUrl: 'http://api.example' })).rejects.toThrow(/HTTPS/);
  });
});
