import { describe, expect, it } from 'vitest';
import {
  createKmsClient,
  DecryptError,
  FormatError,
  KmsClientError,
  type Owner,
} from '../src/index.js';

const owner: Owner = { type: 'client', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f90' };

interface FakeOptions {
  status?: number;
  versions?: Record<number, Buffer>;
  current?: number;
}

// A stand-in for kms-service: answers key requests and records every call.
function fakeKms(options: FakeOptions = {}) {
  const versions = options.versions ?? { 1: Buffer.alloc(32, 1) };
  const state = { current: options.current ?? 1, status: options.status ?? 200 };
  const calls: { method: string; url: string; auth: string | null; body?: unknown }[] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    calls.push({
      method: init?.method ?? 'GET',
      url,
      auth: headers.get('authorization'),
      ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}),
    });
    if (state.status !== 200) return new Response('{}', { status: state.status });
    if (init?.method === 'POST') return new Response('{}', { status: 201 });
    const match = /\/versions\/(\d+)$/.exec(url);
    const version = match ? Number(match[1]) : state.current;
    const key = versions[version];
    if (!key) return new Response('{}', { status: 404 });
    return Response.json({
      owner_type: owner.type,
      owner_id: owner.id,
      version,
      algorithm: 'A256GCM',
      key: key.toString('base64'),
    });
  }) as typeof fetch;
  return { fetchImpl, calls, state };
}

function client(fake: ReturnType<typeof fakeKms>, now = () => 0) {
  return createKmsClient({
    baseUrl: 'http://kms.test/',
    getToken: async () => 'token-123',
    fetch: fake.fetchImpl,
    now,
  });
}

describe('createKmsClient', () => {
  it('encrypts with the current key and decrypts it again, sending the iam token', async () => {
    const fake = fakeKms();
    const kms = client(fake);
    const value = await kms.encrypt(owner, 'hello');
    expect(value.startsWith(`kms1.A256GCM.client.${owner.id}.1.`)).toBe(true);
    expect(await kms.decrypt(value)).toBe('hello');
    expect(fake.calls[0]).toMatchObject({
      method: 'GET',
      url: `http://kms.test/v1/keys/client/${owner.id}`,
      auth: 'Bearer token-123',
    });
  });

  it('keeps keys in memory, and asks once for many concurrent callers', async () => {
    const fake = fakeKms();
    const kms = client(fake);
    await Promise.all([kms.encrypt(owner, 'a'), kms.encrypt(owner, 'b'), kms.encrypt(owner, 'c')]);
    const value = await kms.encrypt(owner, 'd');
    await kms.decrypt(value);
    expect(fake.calls).toHaveLength(1);
  });

  it('asks again once the cache time has passed', async () => {
    const fake = fakeKms();
    let time = 0;
    const kms = client(fake, () => time);
    await kms.encrypt(owner, 'a');
    time = 5 * 60_000 + 1;
    await kms.encrypt(owner, 'b');
    expect(fake.calls).toHaveLength(2);
  });

  it('decrypts an older value with the key version it names', async () => {
    const fake = fakeKms({
      versions: { 1: Buffer.alloc(32, 1), 2: Buffer.alloc(32, 2) },
      current: 1,
    });
    const kms = client(fake);
    const old = await kms.encrypt(owner, 'written with version 1');
    fake.state.current = 2;
    kms.forget(owner);
    const fresh = await kms.encrypt(owner, 'written with version 2');
    expect(fresh).toContain(`.${owner.id}.2.`);
    expect(await kms.decrypt(old)).toBe('written with version 1');
    expect(fake.calls.map((c) => c.url)).toContain(
      `http://kms.test/v1/keys/client/${owner.id}/versions/1`,
    );
  });

  it.each([
    [404, 'key_not_found'],
    [409, 'key_destroying'],
    [410, 'key_destroyed'],
    [403, 'forbidden'],
    [503, 'kms_unavailable'],
  ])('maps kms-service answer %i to %s', async (status, code) => {
    const kms = client(fakeKms({ status }));
    await expect(kms.encrypt(owner, 'x')).rejects.toMatchObject({ code });
  });

  it('reports an unreachable kms-service as kms_unavailable', async () => {
    const kms = createKmsClient({
      baseUrl: 'http://kms.test',
      getToken: async () => 't',
      fetch: (async () => {
        throw new TypeError('fetch failed');
      }) as typeof fetch,
    });
    await expect(kms.encrypt(owner, 'x')).rejects.toBeInstanceOf(KmsClientError);
  });

  it('refuses an unexpected key from kms-service', async () => {
    const kms = createKmsClient({
      baseUrl: 'http://kms.test',
      getToken: async () => 't',
      fetch: (async () =>
        Response.json({ version: 1, algorithm: 'A256GCM', key: 'c2hvcnQ=' })) as typeof fetch,
    });
    await expect(kms.encrypt(owner, 'x')).rejects.toMatchObject({ code: 'bad_response' });
  });

  it('ensureKey asks kms-service to create the key for the owner and business', async () => {
    const fake = fakeKms();
    await client(fake).ensureKey(owner, '0190a6b8-0000-7000-8000-000000000001');
    expect(fake.calls[0]).toMatchObject({
      method: 'POST',
      url: 'http://kms.test/v1/keys',
      body: {
        owner_type: 'client',
        owner_id: owner.id,
        business_id: '0190a6b8-0000-7000-8000-000000000001',
      },
    });
  });

  describe('destroying a key', () => {
    const person: Owner = { type: 'person', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f91' };
    const answer = (status: string, destroyAfter: string | null = null) =>
      Response.json({
        owner_type: 'person',
        owner_id: person.id,
        status,
        current_version: 1,
        destroy_after: destroyAfter,
        destroyed_at: null,
      });

    it('destroy starts the window, sends the reason, and forgets the key from memory', async () => {
      let keyRequests = 0;
      const calls: { method: string; url: string; body?: unknown }[] = [];
      const kms = createKmsClient({
        baseUrl: 'http://kms.test',
        getToken: async () => 't',
        fetch: (async (input: string | URL | Request, init?: RequestInit) => {
          const url = String(input);
          calls.push({
            method: init?.method ?? 'GET',
            url,
            ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}),
          });
          if (url.endsWith('/destroy')) {
            return new Response(
              JSON.stringify({ status: 'destroying', destroy_after: '2027-01-03T00:00:00.000Z' }),
              { status: 202 },
            );
          }
          keyRequests += 1;
          return Response.json({
            owner_type: 'person',
            owner_id: person.id,
            version: 1,
            algorithm: 'A256GCM',
            key: Buffer.alloc(32, 3).toString('base64'),
          });
        }) as typeof fetch,
      });
      await kms.encrypt(person, 'Priya');
      expect(await kms.destroy(person, 'retention')).toEqual({
        status: 'destroying',
        destroyAfter: '2027-01-03T00:00:00.000Z',
        destroyedAt: null,
      });
      expect(calls[1]).toEqual({
        method: 'POST',
        url: `http://kms.test/v1/keys/person/${person.id}/destroy`,
        body: { reason: 'retention' },
      });
      await kms.encrypt(person, 'again');
      expect(keyRequests).toBe(2);
    });

    it('cancelDestroy and status ask kms-service', async () => {
      const urls: string[] = [];
      const kms = createKmsClient({
        baseUrl: 'http://kms.test',
        getToken: async () => 't',
        fetch: (async (input: string | URL | Request, init?: RequestInit) => {
          urls.push(`${init?.method ?? 'GET'} ${String(input)}`);
          return answer('active');
        }) as typeof fetch,
      });
      expect((await kms.cancelDestroy(person)).status).toBe('active');
      expect((await kms.status(person)).status).toBe('active');
      expect(urls).toEqual([
        `POST http://kms.test/v1/keys/person/${person.id}/cancel-destroy`,
        `GET http://kms.test/v1/keys/person/${person.id}/status`,
      ]);
    });

    it('too late to cancel is key_destroyed; an odd answer is bad_response', async () => {
      const gone = createKmsClient({
        baseUrl: 'http://kms.test',
        getToken: async () => 't',
        fetch: (async () => new Response('{}', { status: 410 })) as typeof fetch,
      });
      await expect(gone.cancelDestroy(person)).rejects.toMatchObject({ code: 'key_destroyed' });
      const odd = createKmsClient({
        baseUrl: 'http://kms.test',
        getToken: async () => 't',
        fetch: (async () => answer('melted')) as typeof fetch,
      });
      await expect(odd.status(person)).rejects.toMatchObject({ code: 'bad_response' });
    });
  });

  describe('decryptFor', () => {
    it('decrypts a value of the expected owner', async () => {
      const kms = client(fakeKms());
      const value = await kms.encrypt(owner, 'Example Co');
      expect(await kms.decryptFor(owner, value)).toBe('Example Co');
    });

    it("refuses another owner's value before asking kms-service for any key", async () => {
      const fake = fakeKms();
      const kms = client(fake);
      const value = await kms.encrypt(owner, 'Example Co');
      const calls = fake.calls.length;
      const other: Owner = { type: 'client', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f99' };
      await expect(kms.decryptFor(other, value)).rejects.toBeInstanceOf(DecryptError);
      await expect(kms.decryptFor({ type: 'person', id: owner.id }, value)).rejects.toBeInstanceOf(
        DecryptError,
      );
      expect(fake.calls).toHaveLength(calls);
      // Another spelling of the same uuid is the same owner.
      expect(await kms.decryptFor({ type: 'client', id: owner.id.toUpperCase() }, value)).toBe(
        'Example Co',
      );
      // Plain decrypt keeps trusting the header, as before.
      expect(await kms.decrypt(value)).toBe('Example Co');
    });
  });

  describe('compact values', () => {
    const context = 'analytics.words.term.42';

    it('encrypt with the current key and decrypt with the version they name', async () => {
      const fake = fakeKms({
        versions: { 1: Buffer.alloc(32, 1), 2: Buffer.alloc(32, 2) },
        current: 1,
      });
      const kms = client(fake);
      const old = await kms.encryptCompact(owner, 'best running shoes', context);
      fake.state.current = 2;
      kms.forget(owner);
      const fresh = await kms.encryptCompact(owner, Buffer.from([1, 2, 3]), context);
      expect(fresh.readUInt32BE(1)).toBe(2);
      expect((await kms.decryptCompact(owner, old, context)).toString('utf8')).toBe(
        'best running shoes',
      );
      expect([...(await kms.decryptCompact(owner, fresh, context))]).toEqual([1, 2, 3]);
    });

    it('refuse another owner or context', async () => {
      const kms = client(fakeKms());
      const blob = await kms.encryptCompact(owner, 'secret', context);
      const other: Owner = { type: 'client', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f99' };
      await expect(kms.decryptCompact(other, blob, context)).rejects.toBeInstanceOf(DecryptError);
      await expect(
        kms.decryptCompact(owner, blob, 'analytics.words.term.43'),
      ).rejects.toBeInstanceOf(DecryptError);
    });
  });

  describe('fingerprints', () => {
    const v1 = Buffer.from(
      '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      'hex',
    );

    it('use key version 1 even when a newer key is current, and match the shared vector', async () => {
      const fake = fakeKms({ versions: { 1: v1, 2: Buffer.alloc(32, 2) }, current: 2 });
      const kms = client(fake);
      const fp = await kms.fingerprinter(owner);
      // From test/fixtures/words-v1.json, "ascii term".
      expect(fp('best running shoes').toString('hex')).toBe('26a1a2fcc22aab9c1f140ab1ee7b5b6c');
      expect(fp.uuid('best running shoes')).toBe('26a1a2fc-c22a-ab9c-1f14-0ab1ee7b5b6c');
      expect((await kms.fingerprint(owner, 'example co')).toString('hex')).toBe(
        '142ecbc65938fb185d067f716f32afaa',
      );
      expect(fake.calls.map((c) => c.url)).toEqual([
        `http://kms.test/v1/keys/client/${owner.id}/versions/1`,
      ]);
    });

    it('take a purpose, and each purpose gives different fingerprints', async () => {
      const kms = client(fakeKms({ versions: { 1: v1 } }));
      const urls = await kms.fingerprint(owner, 'best running shoes', 'urls-v1');
      expect(urls.toString('hex')).not.toBe('26a1a2fcc22aab9c1f140ab1ee7b5b6c');
      await expect(kms.fingerprinter(owner, 'Not.Valid')).rejects.toBeInstanceOf(FormatError);
    });

    it('keep the derived key for the cache time, and forget() drops it', async () => {
      const fake = fakeKms({ versions: { 1: v1 } });
      let time = 0;
      const kms = client(fake, () => time);
      const first = await kms.fingerprinter(owner);
      expect(await kms.fingerprinter(owner)).toBe(first);
      expect(fake.calls).toHaveLength(1);
      kms.forget(owner);
      const second = await kms.fingerprinter(owner);
      expect(second).not.toBe(first);
      expect(fake.calls).toHaveLength(2);
      time = 5 * 60_000 + 1;
      expect(await kms.fingerprinter(owner)).not.toBe(second);
      expect(fake.calls).toHaveLength(3);
      // Same key, same fingerprints, however often it is derived.
      expect(first('x').equals(second('x'))).toBe(true);
    });

    it('give one fingerprint per owner whatever the id spelling, and forget() drops every spelling', async () => {
      const fake = fakeKms({ versions: { 1: v1 } });
      const kms = client(fake);
      const upper: Owner = { type: 'client', id: owner.id.toUpperCase() };
      const fp = await kms.fingerprinter(upper);
      expect(fp('best running shoes').toString('hex')).toBe('26a1a2fcc22aab9c1f140ab1ee7b5b6c');
      expect(await kms.fingerprinter(owner)).toBe(fp);
      expect(fake.calls).toHaveLength(1);
      kms.forget(owner);
      await kms.fingerprinter(upper);
      expect(fake.calls).toHaveLength(2);
    });

    it('do not keep a key that arrives after forget() ran', async () => {
      const fake = fakeKms({ versions: { 1: v1 } });
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      const slow = (async (input: string | URL | Request, init?: RequestInit) => {
        await gate;
        return fake.fetchImpl(input, init);
      }) as typeof fetch;
      const kms = createKmsClient({
        baseUrl: 'http://kms.test',
        getToken: async () => 'token-123',
        fetch: slow,
        now: () => 0,
      });
      const pending = kms.fingerprinter(owner);
      const pendingKey = kms.encrypt(owner, 'Example Co');
      await new Promise((resolve) => setTimeout(resolve, 0));
      kms.forget(owner);
      release();
      // The callers that asked before the forget still get their answer...
      await pending;
      await pendingKey;
      expect(fake.calls).toHaveLength(2);
      // ...but nothing was kept: both keys are fetched again.
      await kms.fingerprinter(owner);
      await kms.encrypt(owner, 'Example Co');
      expect(fake.calls).toHaveLength(4);
    });

    it('expire with the key they were derived from, not later', async () => {
      const fake = fakeKms({ versions: { 1: v1 } });
      let time = 0;
      const kms = client(fake, () => time);
      // Key version 1 is fetched and cached at time 0, for 5 minutes.
      await kms.decryptFor(owner, await kms.encrypt(owner, 'Example Co'));
      expect(fake.calls).toHaveLength(1);
      // The fingerprinter derived at 4 minutes reuses that key, so it lasts until 5 minutes too.
      time = 4 * 60_000;
      const first = await kms.fingerprinter(owner);
      expect(fake.calls).toHaveLength(1);
      time = 5 * 60_000 + 1;
      expect(await kms.fingerprinter(owner)).not.toBe(first);
      expect(fake.calls).toHaveLength(2);
    });

    it('fail like other key requests when key version 1 is destroyed', async () => {
      const kms = client(fakeKms({ status: 410 }));
      await expect(kms.fingerprinter(owner)).rejects.toMatchObject({ code: 'key_destroyed' });
    });
  });
});
