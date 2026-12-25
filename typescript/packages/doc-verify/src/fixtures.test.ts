// copyright © 2026 bkey inc. all rights reserved.
//
// The shared vectors under test/fixtures are copies of the BKey server's. This
// proves each copy is, byte for byte, the file test/fixtures/SOURCE.json names:
// its SHA-256 and its git blob id are the recorded ones. A git blob id is a
// hash of the file's bytes, and it is what `git rev-parse <commit>:<path>`
// prints in the source repository, so the record can be checked against the
// source with one command.
//
// With BKEY_ID_BACKEND_DIR set to a checkout of bkey-id-backend that has the
// recorded commit, the last test runs that command and compares. Without it
// the test is reported as skipped, not as passed.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { fixture, fixtureJson } from '../test/support.js';

interface Source {
  files: { file: string; path: string; commit: string; gitBlob: string; sha256: string }[];
  /** Written here from the values of the source files named; not byte copies. */
  derived: { file: string; sha256: string; commit: string; sources: { path: string; gitBlob: string }[] }[];
}

const source = fixtureJson<Source>('SOURCE.json');
const backend = process.env.BKEY_ID_BACKEND_DIR;

const gitBlobId = (bytes: Uint8Array) =>
  createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');

describe('fixtures copied from bkey-id-backend', () => {
  it('records at least one file', () => {
    expect(source.files.length).toBeGreaterThan(0);
  });

  for (const entry of source.files) {
    it(`${entry.file} is the recorded bytes`, () => {
      const bytes = fixture(entry.file);
      expect(createHash('sha256').update(bytes).digest('hex')).toBe(entry.sha256);
      expect(gitBlobId(bytes)).toBe(entry.gitBlob);
    });

    it.skipIf(!backend)(`${entry.file} is the backend's file at ${entry.commit}`, () => {
      const blob = execFileSync('git', ['-C', backend!, 'rev-parse', `${entry.commit}:${entry.path}`], {
        encoding: 'utf8',
      }).trim();
      expect(blob).toBe(entry.gitBlob);
      const theirs = execFileSync('git', ['-C', backend!, 'cat-file', 'blob', blob]);
      expect(Buffer.compare(theirs, Buffer.from(fixture(entry.file)))).toBe(0);
    });
  }
});

// A derived file is not a copy, so there is no blob of the server's to
// compare it with. What is pinned is its own bytes (a change to its values
// must change the record beside it, in the same commit, where a reviewer
// sees it) and, against a checkout, that the source files it was written
// from are the ones recorded.
describe('fixtures derived from bkey-id-backend', () => {
  it('records every fixture in this directory, as a copy or as derived', () => {
    const recorded = [...source.files, ...source.derived].map((entry) => entry.file).sort();
    const present = readdirSync(new URL('../test/fixtures/', import.meta.url))
      .filter((name) => name !== 'SOURCE.json')
      .sort();
    expect(present).toEqual(recorded);
  });

  for (const entry of source.derived) {
    it(`${entry.file} is the recorded bytes`, () => {
      expect(createHash('sha256').update(fixture(entry.file)).digest('hex')).toBe(entry.sha256);
      expect(entry.sources.length).toBeGreaterThan(0);
    });

    for (const from of entry.sources) {
      it.skipIf(!backend)(`${entry.file} was written from the backend's ${from.path} at ${entry.commit}`, () => {
        const blob = execFileSync('git', ['-C', backend!, 'rev-parse', `${entry.commit}:${from.path}`], {
          encoding: 'utf8',
        }).trim();
        expect(blob).toBe(from.gitBlob);
      });
    }
  }
});
