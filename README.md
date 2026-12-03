# ts-kms-client

Shared TypeScript library for DareAISearch services to encrypt and decrypt client and personal data with keys from
[kms-service](https://github.com/DareAISearch/kms-service). It uses the same stored format as
[py-kms-client](https://github.com/DareAISearch/py-kms-client), so data is readable across languages.

**Status:** not built yet. Design: [docs/DESIGN.md](docs/DESIGN.md).

## Develop

```sh
npm install
npm run typecheck
npm run format:check
npm test
npm run build
```
