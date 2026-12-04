# kms-client: design (TypeScript and Python)

**Status:** ts-kms-client is built (2026-12-03); py-kms-client is built (2026-12-04). The same design applies to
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
| `destroy(owner, reason)` | Starts destroying the owner's key: locked at once, destroyed for good after kms-service's 30-day window; also drops it from memory. Needs `can_destroy`. |
| `cancelDestroy(owner)` | Cancels inside the window (`key_destroyed` once it is too late) |
| `status(owner)` | `{ status: 'active' \| 'destroying' \| 'destroyed', destroyAfter, destroyedAt }` |
| `forget(owner)` | Drops the owner's keys from memory |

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

## Cross-language compatibility

Data encrypted by a TypeScript service must be readable by a Python service, and the other way round. Both
libraries are tested against the **same shared test vectors** (fixed keys, values and expected results), as
`ts-async-contract` and `py-async-contract` already do. The vectors are in ts-kms-client's
`test/fixtures/vectors.json`; they were computed independently of the library and must never be regenerated
with it.

## Open

- How lookups by email work (the platform docs say "a keyed hash of the email"): which key the hash uses, and how
  that interacts with deleting a person.
- Exact names and error codes, decided when building.
