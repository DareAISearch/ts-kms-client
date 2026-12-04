import { decryptWithKey, encryptWithKey } from './crypto.js';
import { assertOwner, KEY_BYTES, parse, type Owner } from './format.js';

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
  /** Decrypts a value with the key version it names. */
  decrypt(value: string): Promise<string>;
  /**
   * Starts destroying the owner's key: it is locked at once (nothing more can be decrypted) and destroyed for good
   * after kms-service's cancellation window. Asking again keeps the original date. Needs `can_destroy`.
   */
  destroy(owner: Owner, reason: string): Promise<KeyStatus>;
  /** Cancels a destruction inside the window. Fails with key_destroyed once it is too late. */
  cancelDestroy(owner: Owner): Promise<KeyStatus>;
  /** The key's state. */
  status(owner: Owner): Promise<KeyStatus>;
  /** Drops the owner's keys from memory (for example after a deletion request). */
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

function ownerKey(owner: Owner): string {
  return `${owner.type}:${owner.id}`;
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
    for (const id of cache.keys()) {
      if (id === prefix || id.startsWith(`${prefix}#`)) cache.delete(id);
    }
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
    const promise = fetchKey(owner, version)
      .then((fetched) => {
        cache.set(id, fetched);
        // The current key is also the key for its own version.
        if (version === undefined) cache.set(`${ownerKey(owner)}#${fetched.version}`, fetched);
        return fetched;
      })
      .finally(() => inFlight.delete(id));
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
