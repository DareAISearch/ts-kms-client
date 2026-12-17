# ts-kms-client

Shared TypeScript library for DareAISearch services to encrypt and decrypt client and personal data with keys from
[kms-service](https://github.com/DareAISearch/kms-service). It uses the same stored format as
[py-kms-client](https://github.com/DareAISearch/py-kms-client), so data is readable across languages.

**Status:** built, version 0.2.0. Design: [docs/DESIGN.md](docs/DESIGN.md). Changes: [CHANGELOG.md](CHANGELOG.md).

0.2.0 adds `decryptFor` (refuses another owner's value), `encryptCompact` / `decryptCompact` (a binary format
about half the size, bound to a row context) and `fingerprinter` / `fingerprint` (keyed 16-byte fingerprints
from the owner's key version 1, for grouping in SQL without decrypting).

## Develop

```sh
npm install
npm run typecheck
npm run format:check
npm test
npm run build
```
