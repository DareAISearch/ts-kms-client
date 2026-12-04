import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  DecryptError,
  decryptValueWithKey,
  encryptWithKey,
  FormatError,
  parse,
  type Owner,
} from '../src/index.js';

interface Vector {
  name: string;
  owner_type: 'client' | 'person';
  owner_id: string;
  key_version: number;
  key_hex: string;
  nonce_hex: string;
  plaintext: string;
  expected: string;
}

const { vectors } = JSON.parse(
  readFileSync(new URL('./fixtures/vectors.json', import.meta.url), 'utf8'),
) as { vectors: Vector[] };

const key = Buffer.alloc(32, 7);
const owner: Owner = { type: 'client', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f90' };

describe('shared test vectors', () => {
  for (const v of vectors) {
    it(`encrypts "${v.name}" exactly as the vector says`, () => {
      const result = encryptWithKey(
        Buffer.from(v.key_hex, 'hex'),
        { owner: { type: v.owner_type, id: v.owner_id }, keyVersion: v.key_version },
        v.plaintext,
        Buffer.from(v.nonce_hex, 'hex'),
      );
      expect(result).toBe(v.expected);
    });

    it(`decrypts "${v.name}"`, () => {
      expect(decryptValueWithKey(Buffer.from(v.key_hex, 'hex'), v.expected)).toBe(v.plaintext);
    });
  }
});

describe('encryptWithKey / decrypt', () => {
  it('round-trips, with a fresh nonce every time', () => {
    const a = encryptWithKey(key, { owner, keyVersion: 1 }, 'hello');
    const b = encryptWithKey(key, { owner, keyVersion: 1 }, 'hello');
    expect(a).not.toBe(b);
    expect(decryptValueWithKey(key, a)).toBe('hello');
  });

  it('records the owner, key version and algorithm in the value', () => {
    const value = encryptWithKey(key, { owner, keyVersion: 4 }, 'x');
    expect(parse(value)).toMatchObject({ owner, keyVersion: 4 });
    expect(value.startsWith(`kms1.A256GCM.client.${owner.id}.4.`)).toBe(true);
  });

  it('refuses a value moved to another owner (the header is authenticated)', () => {
    const value = encryptWithKey(key, { owner, keyVersion: 1 }, 'secret');
    const moved = value.replace(owner.id, '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f99');
    expect(() => decryptValueWithKey(key, moved)).toThrow(DecryptError);
  });

  it('refuses a tampered ciphertext and the wrong key, without saying why', () => {
    const value = encryptWithKey(key, { owner, keyVersion: 1 }, 'secret');
    const parts = value.split('.');
    const body = Buffer.from(parts[6]!, 'base64url');
    body[0] = body[0]! ^ 1;
    parts[6] = body.toString('base64url');
    expect(() => decryptValueWithKey(key, parts.join('.'))).toThrow(DecryptError);
    expect(() => decryptValueWithKey(Buffer.alloc(32, 8), value)).toThrow(
      'the value could not be decrypted',
    );
  });

  it('rejects malformed values, keys and owners', () => {
    expect(() => parse('not-a-value')).toThrow(FormatError);
    expect(() =>
      parse('kms9.A256GCM.client.abc.1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA'),
    ).toThrow('unknown format');
    expect(() => encryptWithKey(Buffer.alloc(16), { owner, keyVersion: 1 }, 'x')).toThrow(
      FormatError,
    );
    expect(() =>
      encryptWithKey(key, { owner: { type: 'client', id: 'has.dot' }, keyVersion: 1 }, 'x'),
    ).toThrow(FormatError);
    expect(() => encryptWithKey(key, { owner, keyVersion: 0 }, 'x')).toThrow(FormatError);
  });
});
