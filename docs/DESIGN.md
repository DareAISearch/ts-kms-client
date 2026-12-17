# kms-client: design (TypeScript and Python)

**Status:** ts-kms-client is built (2026-12-03); py-kms-client is built (2026-12-04). ts-kms-client 0.2.0 adds
compact values, fingerprints and `decryptFor` (2026-12-16); py-kms-client has not caught up yet. The same design applies to
[ts-kms-client](https://github.com/DareAISearch/ts-kms-client) and
[py-kms-client](https://github.com/DareAISearch/py-kms-client); keep the two files identical.
The key service itself: [kms-service docs/DESIGN.md](https://github.com/DareAISearch/kms-service/blob/main/docs/DESIGN.md).
Platform decisions: [ARCHITECTURE.md](https://github.com/DareAISearch/dareaisearch-platform-api/blob/main/docs/ai/ARCHITECTURE.md)
("Deleting data and encryption keys") and
[DECISIONS.md](https://github.com/DareAISearch/dareaisearch-platform-api/blob/main/docs/ai/DECISIONS.md) (D30, D31).

## Why it exists

Every DareAISearch service that stores client or personal data must encrypt it with that client's or person's key,
so that destroying the key in kms-service makes the data unreadable everywhere. **No service writes its own
encryption code.** These two libraries are the one tested implementation, following the pattern of
`ts-auth-boilerplate` / `py-auth-boilerplate` and `ts-async-contract` / `py-async-contract`.

## What it offers

| Call | Does |
|---|---|
| `createKmsClient({ baseUrl, getToken, keyCacheTtlMs?, timeoutMs? })` | A client for kms-service. `getToken` returns an iam token with audience `kms-service` (for example ts-auth-boilerplate's token provider). |
| `ensureKey(owner, businessId)` | Creates the owner's key in kms-service if it does not exist yet (asking twice is safe) |
| `encrypt(owner, value)` | Encrypts a value with the owner's current key and returns one self-describing string |
| `decrypt(value)` | Reads which key version the value needs, gets it, and returns the original value |
| `decryptFor(owner, value)` | Like `decrypt`, but refuses (`DecryptError`) a value whose header names another owner, before any key is fetched. Use it wherever the owner is known from the row. |
| `encryptCompact(owner, value, context)` | Encrypts bytes or a string into the compact binary format (see "Compact values"); `context` says where the value lives |
| `decryptCompact(owner, blob, context)` | Decrypts a compact value; owner and context must match what it was encrypted for. Returns bytes. |
| `fingerprinter(owner, purpose = 'words-v1')` | A synchronous function `value -> 16-byte fingerprint` (plus `.uuid(value)` for uuid columns), derived from the owner's key version 1 (see "Fingerprints") |
| `fingerprint(owner, value, purpose = 'words-v1')` | One fingerprint; a convenience over `fingerprinter` |
| `destroy(owner, reason)` | Starts destroying the owner's key: locked at once, destroyed for good after kms-service's 30-day window; also drops it from memory. Needs `can_destroy`. |
| `cancelDestroy(owner)` | Cancels inside the window (`key_destroyed` once it is too late) |
| `status(owner)` | `{ status: 'active' \| 'destroying' \| 'destroyed', destroyAfter, destroyedAt }` |
| `forget(owner)` | Drops the owner's keys, and fingerprint keys derived from them, from memory |

`owner` is `{ type: 'client' | 'person', id }`. Errors are `KmsClientError` with a `code`: `key_not_found`,
`key_destroying` (inside the 30-day window), `key_destroyed`, `forbidden`, `kms_unavailable`, `bad_response`.
A value that does not decrypt gives `DecryptError`, which never says why.

## How it works

- **Keys come from kms-service**, requested with the service's iam M2M token (`aud = kms-service`), using the
  existing auth library.
- **Keys are kept in memory for a few minutes** and never written to disk or logs.
- **Encryption is AES-256-GCM** from the language's built-in crypto, with a fresh random nonce for every value.
- **One stored format**, the same in both languages, carrying everything needed to decrypt:

  ```
  kms1.A256GCM.<owner type>.<owner id>.<key version>.<nonce, base64url>.<ciphertext + tag, base64url>
  ```

  The first five parts (the header) are also the additional authenticated data, so a value moved to another owner,
  key version or algorithm fails to decrypt.
  Recording the algorithm and key version keeps the format **crypto-agile** (platform decision D59): algorithms
  can be replaced later without breaking existing data.
- **A destroyed key** (after a deletion request) gives a clear "key destroyed" error, which services treat as
  "this data has been deleted", never as a crash.

## Compact values

For values kept in very large numbers (analytics words, archive files), the text format's header and base64
roughly double the size. The compact format is binary:

```
byte 0: 0x01 (kms1 compact, AES-256-GCM) | bytes 1-4: key version, unsigned big-endian | bytes 5-16: nonce | rest: ciphertext + 16-byte tag
```

The owner is not stored, because the caller always knows it from the row. Instead the additional authenticated
data is `kms1c.A256GCM.<owner type>.<owner id>.<key version>.<context>` (UTF-8), where the context is a non-empty
string saying where the value lives (for example table, column and row id). A value copied to another owner or
another row, or with any byte changed, fails to decrypt. A short value takes 33 bytes plus its own length, about
half the text format.

The owner id in the AAD is lower-cased. kms-service stores owner ids as uuids, so every spelling of one uuid gets
the same key; lower-casing makes every spelling read the same values too. A string value that is not well-formed
Unicode (a lone surrogate) is refused with `FormatError`, because it has no exact UTF-8 form; bytes are taken as
they are.

## Fingerprints

A fingerprint lets a database group, join and count equal values without seeing them. It is the first 16 bytes of
HMAC-SHA256 over the value's UTF-8 bytes, keyed with:

```
HKDF-SHA256(IKM = the owner's key version 1, salt = "kms1.fingerprint.salt",
            info = "kms1.HMAC-SHA256.<owner type>.<owner id>.1.<purpose>", length = 32)
```

- **Always key version 1**, which is never rotated (platform decision D31), so fingerprints stay equal for the
  owner's whole life even when the current key rotates. Destroying the owner's key still makes them meaningless.
- **The purpose** (lower-case letters, digits and dashes) keeps fingerprints for different uses apart. `words-v1`
  is the analytics words purpose.
- **The owner id is lower-cased** in the info string, so every spelling of the same uuid (which kms-service treats
  as one owner with one key) gives the same fingerprints. Otherwise totals would split by where the id came from.
- **The library hashes values exactly as given.** Normalising a value first (case, spaces, URL form) is the
  caller's job, and is locked by the caller's own tests. The one exception: a value that is not well-formed
  Unicode (a lone surrogate, for example text cut in the middle of an emoji) is refused with `FormatError`. Node
  would quietly turn it into U+FFFD, so unrelated values would share a fingerprint, and Python cannot encode it.
- The derived key is kept in memory for the same few minutes as the key version 1 it came from, never longer,
  and dropped by `forget`. A key request still out when `forget` runs returns to its caller but is not cached.

## Cross-language compatibility

Data encrypted by a TypeScript service must be readable by a Python service, and the other way round. Both
libraries are tested against the **same shared test vectors** (fixed keys, values and expected results), as
`ts-async-contract` and `py-async-contract` already do. The vectors are in ts-kms-client's `test/fixtures/`:
`vectors.json` (text format), `compact-v1.json` (compact format) and `words-v1.json` (fingerprints, with the
derived key as an intermediate step). They were computed independently of the library and must never be
regenerated with it.

## Open

- How lookups by email work (the platform docs say "a keyed hash of the email"): which key the hash uses, and how
  that interacts with deleting a person.
- Exact names and error codes, decided when building.
