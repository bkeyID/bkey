// copyright © 2025-2026 bkey inc. all rights reserved.

import { describe, expect, it } from 'vitest';
import type { Envelope, VerificationResult } from '@bkey/sdk';
import { formatEnvelope, formatVerification } from './docsign.js';

const ID = '3f0c8f5e-1d0a-4a52-9a53-0d6f7a1b2c3d';

const signer = (name: string, extra: Record<string, unknown> = {}) => ({
  signerDid: null,
  signerEmail: `${name.toLowerCase()}@example.com`,
  signerName: name,
  role: 'signer',
  status: 'signed',
  signedAt: '2026-12-02T00:00:00.000Z',
  rejectedAt: null,
  signatureValid: true,
  signatureFailure: null,
  ...extra,
});

const verification = (extra: Record<string, unknown>) =>
  ({
    verified: true,
    signingRequestBundleId: ID,
    title: 'Resolution',
    completedAt: '2026-12-02T00:00:00.000Z',
    sha256Hash: 'a'.repeat(64),
    documentHash: 'b'.repeat(64),
    signatureProof: {},
    ...extra,
  }) as unknown as VerificationResult;

describe('formatVerification', () => {
  it('reads as before for a document with no group and no embedded signer', () => {
    const lines = formatVerification(verification({ signers: [signer('Alex', { assurance: 'device_key' })] }));
    expect(lines[0]).toBe('Verified: every signer signed and every signature checks.');
    expect(lines.at(-1)).toBe('  signed   Alex <alex@example.com> [signer] — signature valid');
    expect(lines.join('\n')).not.toMatch(/group|Identified/i);
  });

  it("gives each signer group's line, and does not say every signer signed", () => {
    const lines = formatVerification(
      verification({
        signers: [
          signer('Ada', { group: 'Board' }),
          signer('Ben', { group: 'Board' }),
          signer('Cy', { group: 'Board', status: 'not_needed', signedAt: null, signatureValid: null }),
        ],
        groups: [
          {
            name: 'Board',
            threshold: 2,
            size: 3,
            met: true,
            signed: ['Ada', 'Ben'],
            notSigned: [{ name: 'Cy', outcome: 'not_needed' }],
            summary: '2 of 3 required; 2 signed (Ada and Ben)',
          },
        ],
      }),
    );
    expect(lines[0]).toBe(
      'Verified: every signer outside a group signed, every signer group reached its threshold, and every signature checks.',
    );
    expect(lines).toContain('  signed   Ada <ada@example.com> [signer] [group: Board] — signature valid');
    expect(lines).toContain('  not_needed Cy <cy@example.com> [signer] [group: Board] — nothing to check');
    expect(lines.at(-1)).toBe('  Group Board: 2 of 3 required; 2 signed (Ada and Ben)');
  });

  it('says under an embedded signer who identified them, even when the API sent no words for it', () => {
    const said = formatVerification(
      verification({
        signers: [
          signer('Ben', {
            assurance: 'embedded_sender_vouched',
            identifiedBy: 'Olive Owner',
            identityStatement: 'Identified by Olive Owner, not by BKey',
          }),
        ],
      }),
    );
    expect(said.slice(-2)).toEqual([
      '  signed   Ben <ben@example.com> [signer] — signature valid',
      '           Identified by Olive Owner, not by BKey',
    ]);
    const unsaid = formatVerification(
      verification({ signers: [signer('Ben', { assurance: 'embedded_sender_vouched' })] }),
    );
    expect(unsaid.at(-1)).toBe('           Identified by the sender, not by BKey');
  });
});

describe('formatEnvelope', () => {
  const envelope = (extra: Record<string, unknown>) =>
    ({ id: ID, title: 'Resolution', status: 'active', ...extra }) as unknown as Envelope;

  it('shows each group with its count, and marks members and embedded-only signers', () => {
    const lines = formatEnvelope(
      envelope({
        signers: [
          signer('Ada', { groupId: 'g1' }),
          signer('Ben', { groupId: 'g1', status: 'notified', signedAt: null, deliverBy: 'embedded' }),
          signer('Dee', { groupId: null, status: 'notified', signedAt: null, deliverBy: 'email' }),
        ],
        groups: [
          { id: 'g1', name: 'Board', threshold: 2, size: 3, signed: 1, stepOrder: 1, status: 'open' },
          { id: 'g2', name: 'Officers', threshold: 2, size: 2, signed: 0, stepOrder: 1, status: 'failed' },
          { id: 'g3', name: 'Witnesses', threshold: 1, size: 2, signed: 1, stepOrder: 1, status: 'met' },
        ],
      }),
    );
    expect(lines).toContain('    signed   Ada <ada@example.com> [group: Board]  2026-12-02T00:00:00.000Z');
    expect(lines).toContain('    notified Ben <ben@example.com> [group: Board] [embedded link only]');
    expect(lines).toContain('    notified Dee <dee@example.com>');
    expect(lines.slice(-4)).toEqual([
      '  Signer groups:',
      '    Board: 2 of 3 required; 1 signed (open)',
      '    Officers: 2 of 2 required; 0 signed (can no longer be reached: this request cannot complete)',
      '    Witnesses: 1 of 2 required; 1 signed (reached)',
    ]);
  });

  it('reads as before with no group', () => {
    const lines = formatEnvelope(envelope({ signers: [signer('Alex')] }));
    expect(lines.at(-1)).toBe('    signed   Alex <alex@example.com>  2026-12-02T00:00:00.000Z');
    expect(lines.join('\n')).not.toMatch(/group|embedded/i);
  });
});

describe('text from the server never acts on the terminal', () => {
  // An escape sequence, a line break, a bidi override and a zero-width space.
  const HOSTILE = '\u001b]52;c;ZWNobw==\u0007\nX\u202e\u200b';
  const UNSEEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

  it('formatVerification: group names, summaries, the identity statement, names and the title', () => {
    const lines = formatVerification(
      verification({
        title: `Deed${HOSTILE}`,
        signers: [
          signer(`Ben${HOSTILE}`, {
            signerEmail: 'ben@example.com',
            group: `Board${HOSTILE}`,
            assurance: 'embedded_sender_vouched',
            identifiedBy: `Olive${HOSTILE}`,
            identityStatement: `Identified by Olive${HOSTILE}, not by BKey`,
          }),
        ],
        groups: [
          {
            name: `Board${HOSTILE}`,
            threshold: 1,
            size: 2,
            met: true,
            signed: [`Ben${HOSTILE}`],
            notSigned: [],
            summary: `1 of 2 required; 1 signed (Ben${HOSTILE})`,
          },
        ],
      }),
    );
    for (const line of lines) expect(line).not.toMatch(UNSEEN);
    expect(lines).toContain('           Identified by Olive?]52;c;ZWNobw==??X??, not by BKey');
    expect(lines.at(-1)).toBe('  Group Board?]52;c;ZWNobw==??X??: 1 of 2 required; 1 signed (Ben?]52;c;ZWNobw==??X??)');
  });

  it('formatEnvelope: group names, signer names and the title', () => {
    const lines = formatEnvelope({
      id: ID,
      title: `Deed${HOSTILE}`,
      status: 'active',
      signers: [signer(`Ada${HOSTILE}`, { groupId: 'g1' })],
      groups: [{ id: 'g1', name: `Board${HOSTILE}`, threshold: 1, size: 2, signed: 1, stepOrder: 1, status: 'met' }],
    } as unknown as Envelope);
    for (const line of lines) expect(line).not.toMatch(UNSEEN);
    expect(lines.at(-1)).toBe('    Board?]52;c;ZWNobw==??X??: 1 of 2 required; 1 signed (reached)');
  });
});
