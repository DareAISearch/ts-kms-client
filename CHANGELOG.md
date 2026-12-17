# Changelog

## 0.2.0

Added, with no change to existing calls or to the text format:

- `decryptFor(owner, value)`: like `decrypt`, but refuses a value whose header names another owner, before any
  key is fetched.
- `encryptCompact(owner, value, context)` / `decryptCompact(owner, blob, context)`: a binary format (format byte,
  key version, nonce, ciphertext and tag) about half the size of the text format. The owner and a row context are
  bound as additional authenticated data. Pure helpers: `encryptCompactWithKey`, `decryptCompactWithKey`,
  `parseCompact`, `compactAad`.
- `fingerprinter(owner, purpose = 'words-v1')` / `fingerprint(owner, value, purpose)`: keyed 16-byte fingerprints
  (HMAC-SHA256 with a key derived by HKDF from the owner's key version 1). The derived key is cached like other
  keys and dropped by `forget`. Pure helpers: `deriveFingerprintKey`, `fingerprintWithKey`,
  `fingerprinterFromKey`, `fingerprintUuid`, `fingerprintInfo`.
- The owner id is lower-cased wherever it goes into the new crypto (the fingerprint HKDF info, the compact AAD)
  and into the key cache, so every spelling of the same uuid gives the same fingerprints and reads the same
  compact values, and `forget` drops them all. `decryptFor` compares owner ids the same way.
- Strings that are not well-formed Unicode (lone surrogates) are refused with `FormatError` by fingerprints and
  by `encryptCompact`, instead of being turned into U+FFFD.
- `forget` (and `destroy`) now also win over a key request that is still out: its key returns to the caller but
  is not cached. A fingerprint key never outlives the key version 1 it was derived from.
- Shared test vectors for both: `test/fixtures/compact-v1.json` and `test/fixtures/words-v1.json`.

## 0.1.0

First release: the `kms1` text format, AES-256-GCM, the kms-service client (`ensureKey`, `encrypt`, `decrypt`,
`destroy`, `cancelDestroy`, `status`, `forget`) and shared test vectors.
