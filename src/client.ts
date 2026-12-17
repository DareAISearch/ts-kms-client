import { decryptCompactWithKey, encryptCompactWithKey, parseCompact } from './compact.js';
import { DecryptError, decryptWithKey, encryptWithKey } from './crypto.js';
import {
  DEFAULT_FINGERPRINT_PURPOSE,
  deriveFingerprintKey,
  FINGERPRINT_KEY_VERSION,
  fingerprinterFromKey,
  fingerprintInfo,
  type Fingerprinter,
} from './fingerprint.js';
import { assertOwner, canonicalOwnerId, KEY_BYTES, parse, type Owner } from './format.js';

// Talks to kms-service (docs/DESIGN.md): gets the key a value needs with the caller's iam token,
// keeps it in memory for a few minutes, and encrypts or decrypts locally. Keys are never written to
// disk or logs.

export type KmsErrorCode =
  | 'key_not_found'
  | 'key_destroying'
  | 'key_destroyed'
  | 'forbidden'
  | 'kms_unavailable'
  | 'bad_response';

export class KmsClientError extends Error {
  constructor(
    public readonly code: KmsErrorCode,
    message: string,
    public readonly status?: number,
  ) {
    super(message);
    this.name = 'KmsClientError';
  }
}

export interface KmsClientOptions {
  /** kms-service's base URL, for example http://kms-service:8012 */
  baseUrl: string;
  /** Returns an iam token with audience kms-service (for example ts-auth-boilerplate's token provider). */
  getToken: () => Promise<string>;
  /** How long a key stays in memory. Default 5 minutes. */
  keyCacheTtlMs?: number;
  /** Per-request timeout. Default 5 seconds. */
  timeoutMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
}

/** Where a key is in its life (kms-service docs/DESIGN.md, "Destroy"). */
export interface KeyStatus {
  status: 'active' | 'destroying' | 'destroyed';
  /** While destroying: when the key is destroyed for good (ISO 8601). */
  destroyAfter: string | null;
  destroyedAt: string | null;
}

export interface KmsClient {
  /** Creates the owner's key in kms-service if it does not exist yet; asking twice is safe. */
  ensureKey(owner: Owner, businessId: string): Promise<void>;
  /** Encrypts a value with the owner's current key. */
  encrypt(owner: Owner, plaintext: string): Promise<string>;
  /** Decrypts a value with the key version it names. Trusts the owner the value names; see decryptFor. */
  decrypt(value: string): Promise<string>;
  /**
   * Like decrypt, but only for the owner the caller expects: a value whose header names any other owner is
   * refused with DecryptError before any key is fetched. Use it wherever the owner is known from the row.
   */
  decryptFor(owner: Owner, value: string): Promise<string>;
  /**
   * Encrypts bytes or a string (as UTF-8) into the compact binary format, about half the size of the text
   * format. `context` says where the value lives (for example table, column and row id) and must be given
   * again to decrypt.
   */
  encryptCompact(owner: Owner, plaintext: Uint8Array | string, context: string): Promise<Buffer>;
  /** Decrypts a compact value; the owner and context must be the ones it was encrypted for. */
  decryptCompact(owner: Owner, blob: Uint8Array, context: string): Promise<Buffer>;
  /**
   * A synchronous fingerprint function for the owner and purpose, derived from the owner's key version 1.
   * The derived key is kept in memory like other keys; the returned function holds it while it is kept,
   * so fetch a new one per job or request rather than keeping it for good.
   */
  fingerprinter(owner: Owner, purpose?: string): Promise<Fingerprinter>;
  /** One fingerprint (16 bytes); a convenience over fingerprinter. */
  fingerprint(owner: Owner, value: string, purpose?: string): Promise<Buffer>;
  /**
   * Starts destroying the owner's key: it is locked at once (nothing more can be decrypted) and destroyed for good
   * after kms-service's cancellation window. Asking again keeps the original date. Needs `can_destroy`.
   */
  destroy(owner: Owner, reason: string): Promise<KeyStatus>;
  /** Cancels a destruction inside the window. Fails with key_destroyed once it is too late. */
  cancelDestroy(owner: Owner): Promise<KeyStatus>;
  /** The key's state. */
  status(owner: Owner): Promise<KeyStatus>;
  /**
   * Drops the owner's keys, including derived fingerprint keys, from memory (for example after a deletion
   * request). A key request still out when this runs returns to its caller but is not cached.
   */
  forget(owner: Owner): void;
}

interface CachedKey {
  version: number;
  key: Uint8Array;
  expiresAt: number;
}

interface KeyResponse {
  owner_type: string;
  owner_id: string;
  version: number;
  algorithm: string;
  key: string;
}

// Lower-cased like the crypto (canonicalOwnerId), so forget() with any spelling of an owner's uuid drops
// every key cached for it.
function ownerKey(owner: Owner): string {
  return `${owner.type}:${canonicalOwnerId(owner.id)}`;
}

export function createKmsClient(options: KmsClientOptions): KmsClient {
  const baseUrl = options.baseUrl.replace(/\/+$/, '');
  const ttl = options.keyCacheTtlMs ?? 5 * 60_000;
  const timeoutMs = options.timeoutMs ?? 5_000;
  const doFetch = options.fetch ?? globalThis.fetch;
  const now = options.now ?? Date.now;

  // "client:<id>" -> current key; "client:<id>#<version>" -> a specific version.
  const cache = new Map<string, CachedKey>();
  // One request per key at a time, however many callers ask at once.
  const inFlight = new Map<string, Promise<CachedKey>>();
  // "client:<id>#<purpose>" -> fingerprinter derived from key version 1, kept as long as a key.
  const fingerprinters = new Map<string, { fingerprinter: Fingerprinter; expiresAt: number }>();
  // "client:<id>" -> how many times forget() ran for the owner. A key request that started before a forget()
  // must not put its key back in memory when it finishes; it compares this number before caching.
  const generations = new Map<string, number>();
  const generation = (owner: Owner) => generations.get(ownerKey(owner)) ?? 0;

  async function request(method: 'GET' | 'POST', path: string, body?: unknown): Promise<Response> {
    let response: Response;
    try {
      const token = await options.getToken();
      response = await doFetch(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw new KmsClientError('kms_unavailable', 'kms-service could not be reached');
    }
    if (response.ok) return response;
    const code: KmsErrorCode =
      response.status === 404
        ? 'key_not_found'
        : response.status === 409
          ? 'key_destroying'
          : response.status === 410
            ? 'key_destroyed'
            : response.status === 401 || response.status === 403
              ? 'forbidden'
              : 'kms_unavailable';
    throw new KmsClientError(code, `kms-service answered ${response.status}`, response.status);
  }

  async function keyStatus(response: Response): Promise<KeyStatus> {
    let body: { status?: unknown; destroy_after?: unknown; destroyed_at?: unknown };
    try {
      body = (await response.json()) as typeof body;
    } catch {
      throw new KmsClientError('bad_response', 'kms-service sent an unreadable answer');
    }
    const status = body.status;
    if (status !== 'active' && status !== 'destroying' && status !== 'destroyed') {
      throw new KmsClientError('bad_response', 'kms-service sent an unexpected key status');
    }
    const at = (v: unknown) => (typeof v === 'string' ? v : null);
    return { status, destroyAfter: at(body.destroy_after), destroyedAt: at(body.destroyed_at) };
  }

  function forget(owner: Owner): void {
    const prefix = ownerKey(owner);
    generations.set(prefix, generation(owner) + 1);
    for (const id of cache.keys()) {
      if (id === prefix || id.startsWith(`${prefix}#`)) cache.delete(id);
    }
    for (const id of fingerprinters.keys()) {
      if (id.startsWith(`${prefix}#`)) fingerprinters.delete(id);
    }
    // Later callers start a new request rather than joining one that began before the forget.
    for (const id of inFlight.keys()) {
      if (id === prefix || id.startsWith(`${prefix}#`)) inFlight.delete(id);
    }
  }

  async function getFingerprinter(owner: Owner, purpose: string): Promise<Fingerprinter> {
    // Checks the owner and purpose before anything is fetched.
    fingerprintInfo(owner, purpose);
    const id = `${ownerKey(owner)}#${purpose}`;
    const cached = fingerprinters.get(id);
    if (cached && cached.expiresAt > now()) return cached.fingerprinter;
    const startedAt = generation(owner);
    // Always version 1, never the current key: fingerprints must not change when the key rotates.
    const source = await getKey(owner, FINGERPRINT_KEY_VERSION);
    const fingerprinter = fingerprinterFromKey(deriveFingerprintKey(source.key, owner, purpose));
    // Not cached if forget() ran meanwhile, and never kept longer than the key it came from.
    if (generation(owner) === startedAt) {
      fingerprinters.set(id, { fingerprinter, expiresAt: source.expiresAt });
    }
    return fingerprinter;
  }

  const keyPath = (owner: Owner) => `/v1/keys/${owner.type}/${encodeURIComponent(owner.id)}`;

  async function fetchKey(owner: Owner, version?: number): Promise<CachedKey> {
    const base = `/v1/keys/${owner.type}/${encodeURIComponent(owner.id)}`;
    const response = await request(
      'GET',
      version === undefined ? base : `${base}/versions/${version}`,
    );
    let body: KeyResponse;
    try {
      body = (await response.json()) as KeyResponse;
    } catch {
      throw new KmsClientError('bad_response', 'kms-service sent an unreadable answer');
    }
    const key = typeof body.key === 'string' ? Buffer.from(body.key, 'base64') : undefined;
    if (
      !key ||
      key.length !== KEY_BYTES ||
      body.algorithm !== 'A256GCM' ||
      !Number.isSafeInteger(body.version) ||
      body.version < 1 ||
      (version !== undefined && body.version !== version)
    ) {
      throw new KmsClientError('bad_response', 'kms-service sent an unexpected key');
    }
    return { version: body.version, key, expiresAt: now() + ttl };
  }

  async function getKey(owner: Owner, version?: number): Promise<CachedKey> {
    const id = version === undefined ? ownerKey(owner) : `${ownerKey(owner)}#${version}`;
    const cached = cache.get(id);
    if (cached && cached.expiresAt > now()) return cached;
    const pending = inFlight.get(id);
    if (pending) return pending;
    const startedAt = generation(owner);
    const promise: Promise<CachedKey> = fetchKey(owner, version)
      .then((fetched) => {
        // A forget() while the request was out wins: the caller gets the key, but it is not kept.
        if (generation(owner) !== startedAt) return fetched;
        cache.set(id, fetched);
        // The current key is also the key for its own version.
        if (version === undefined) cache.set(`${ownerKey(owner)}#${fetched.version}`, fetched);
        return fetched;
      })
      .finally(() => {
        // Only remove our own entry; forget() may have let a newer request take the slot.
        if (inFlight.get(id) === promise) inFlight.delete(id);
      });
    inFlight.set(id, promise);
    return promise;
  }

  return {
    async ensureKey(owner, businessId) {
      assertOwner(owner);
      await request('POST', '/v1/keys', {
        owner_type: owner.type,
        owner_id: owner.id,
        business_id: businessId,
      });
    },

    async encrypt(owner, plaintext) {
      assertOwner(owner);
      const { key, version } = await getKey(owner);
      return encryptWithKey(key, { owner, keyVersion: version }, plaintext);
    },

    async decrypt(value) {
      const parsed = parse(value);
      const { key } = await getKey(parsed.owner, parsed.keyVersion);
      return decryptWithKey(key, parsed);
    },

    async decryptFor(owner, value) {
      assertOwner(owner);
      const parsed = parse(value);
      // The header is authenticated, but only against the key it names, so a value copied from another
      // owner's row would decrypt with that owner's key. Refuse it before fetching anything.
      if (
        parsed.owner.type !== owner.type ||
        canonicalOwnerId(parsed.owner.id) !== canonicalOwnerId(owner.id)
      ) {
        throw new DecryptError();
      }
      const { key } = await getKey(parsed.owner, parsed.keyVersion);
      return decryptWithKey(key, parsed);
    },

    async encryptCompact(owner, plaintext, context) {
      assertOwner(owner);
      const { key, version } = await getKey(owner);
      return encryptCompactWithKey(key, { owner, keyVersion: version }, plaintext, context);
    },

    async decryptCompact(owner, blob, context) {
      assertOwner(owner);
      const { keyVersion } = parseCompact(blob);
      const { key } = await getKey(owner, keyVersion);
      return decryptCompactWithKey(key, owner, blob, context);
    },

    fingerprinter(owner, purpose = DEFAULT_FINGERPRINT_PURPOSE) {
      return getFingerprinter(owner, purpose);
    },

    async fingerprint(owner, value, purpose = DEFAULT_FINGERPRINT_PURPOSE) {
      return (await getFingerprinter(owner, purpose))(value);
    },

    async destroy(owner, reason) {
      assertOwner(owner);
      const status = await keyStatus(
        await request('POST', `${keyPath(owner)}/destroy`, { reason }),
      );
      forget(owner);
      return status;
    },

    async cancelDestroy(owner) {
      assertOwner(owner);
      return keyStatus(await request('POST', `${keyPath(owner)}/cancel-destroy`));
    },

    async status(owner) {
      assertOwner(owner);
      return keyStatus(await request('GET', `${keyPath(owner)}/status`));
    },

    forget,
  };
}
