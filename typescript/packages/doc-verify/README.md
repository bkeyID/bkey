# @bkey/doc-verify

Read and check the proof inside a BKey-signed PDF, from the file alone: no BKey
account, no request to BKey, no trust in BKey's check page.

Every PDF completed through BKey carries an attached file,
`bkey-sign-proof.json`. This package reads it out of the PDF's bytes.

```ts
import { readFile } from 'node:fs/promises';
import { extractProof } from '@bkey/doc-verify';

const result = await extractProof(await readFile('contract-signed.pdf'));
if (result.ok) console.log(result.proof);
else console.log(result.status, result.reason, result.detail);
```

`extractProof` makes no request and opens no file. It treats the PDF as hostile:
the file size, the proof size, and every step of parsing are bounded, and it
never throws for anything in the bytes it is given. A file it cannot read comes
back as `invalid` (not a readable BKey-signed PDF) or `unverifiable` (this
reader could not read it, which says nothing about the document), with a reason
code.

`fieldValuesHash` is the hash a signer signs over the values they typed into a
document's boxes. It is checked here against the BKey server's own test
vectors, copied byte for byte (`test/fixtures/SOURCE.json` records where from).

Node 20.19 or later, and current browsers: it needs `DecompressionStream` and
nothing else from the platform.
