import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  deriveFingerprintKey,
  fingerprintInfo,
  fingerprintUuid,
  fingerprintWithKey,
  fingerprinterFromKey,
  FormatError,
  type Owner,
} from '../src/index.js';

interface FingerprintVector {
  name: string;
  owner_type: 'client' | 'person';
  owner_id: string;
  purpose: string;
  key_v1_hex: string;
  hkdf_info: string;
  derived_key_hex: string;
  values: { value: string; fingerprint_hex: string; fingerprint_uuid: string }[];
}

const { vectors, rejected_values: rejectedValues } = JSON.parse(
  readFileSync(new URL('./fixtures/words-v1.json', import.meta.url), 'utf8'),
) as { vectors: FingerprintVector[]; rejected_values: string[] };

const key = Buffer.alloc(32, 7);
const owner: Owner = { type: 'client', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f90' };

describe('shared fingerprint vectors', () => {
  for (const v of vectors) {
    const vOwner: Owner = { type: v.owner_type, id: v.owner_id };

    it(`derives the key for "${v.name}" exactly as the vector says`, () => {
      expect(fingerprintInfo(vOwner, v.purpose)).toBe(v.hkdf_info);
      const derived = deriveFingerprintKey(Buffer.from(v.key_v1_hex, 'hex'), vOwner, v.purpose);
      expect(derived.toString('hex')).toBe(v.derived_key_hex);
    });

    it(`fingerprints every value of "${v.name}" exactly as the vector says`, () => {
      const fp = fingerprinterFromKey(Buffer.from(v.derived_key_hex, 'hex'));
      for (const item of v.values) {
        expect(fp(item.value).toString('hex')).toBe(item.fingerprint_hex);
        expect(fp.uuid(item.value)).toBe(item.fingerprint_uuid);
      }
    });
  }
});

describe('fingerprints', () => {
  it('are 16 bytes and the same every time for the same owner, purpose and value', () => {
    const fp = fingerprinterFromKey(deriveFingerprintKey(key, owner, 'words-v1'));
    expect(fp('example co')).toHaveLength(16);
    expect(fp('example co').equals(fp('example co'))).toBe(true);
    expect(fp('example co').equals(fp('Example Co'))).toBe(false);
  });

  it('differ between owners and between purposes, even with the same key bytes', () => {
    const other: Owner = { type: 'client', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f99' };
    const a = fingerprintWithKey(deriveFingerprintKey(key, owner, 'words-v1'), 'x');
    const b = fingerprintWithKey(deriveFingerprintKey(key, other, 'words-v1'), 'x');
    const c = fingerprintWithKey(deriveFingerprintKey(key, owner, 'urls-v1'), 'x');
    expect(a.equals(b)).toBe(false);
    expect(a.equals(c)).toBe(false);
  });

  it('write as a lower-case uuid', () => {
    expect(fingerprintUuid(Buffer.from('00112233445566778899aabbccddeeff', 'hex'))).toBe(
      '00112233-4455-6677-8899-aabbccddeeff',
    );
    expect(() => fingerprintUuid(Buffer.alloc(15))).toThrow(FormatError);
  });

  it('are the same for every spelling of the owner id, since kms-service gives them all one key', () => {
    const lower = fingerprinterFromKey(deriveFingerprintKey(key, owner, 'words-v1'));
    const upper = fingerprinterFromKey(
      deriveFingerprintKey(key, { type: 'client', id: owner.id.toUpperCase() }, 'words-v1'),
    );
    expect(upper('Example Co').equals(lower('Example Co'))).toBe(true);
  });

  it('refuse strings with a lone surrogate instead of merging them into U+FFFD', () => {
    const fp = fingerprinterFromKey(deriveFingerprintKey(key, owner, 'words-v1'));
    expect(rejectedValues.length).toBeGreaterThan(0);
    for (const value of rejectedValues) {
      expect(() => fp(value)).toThrow(FormatError);
      expect(() => fp.uuid(value)).toThrow(FormatError);
    }
    // A whole surrogate pair is fine, and differs from the replacement character.
    expect(fp('\u{1F45F}').equals(fp('\uFFFD'))).toBe(false);
  });

  it('reject bad keys, owners and purposes', () => {
    expect(() => deriveFingerprintKey(Buffer.alloc(16), owner, 'words-v1')).toThrow(FormatError);
    expect(() => deriveFingerprintKey(key, { type: 'client', id: 'a.b' }, 'words-v1')).toThrow(
      FormatError,
    );
    for (const purpose of ['', 'Words', 'words.v1', '-words', 'a'.repeat(64)]) {
      expect(() => deriveFingerprintKey(key, owner, purpose)).toThrow(FormatError);
    }
    expect(() => fingerprinterFromKey(Buffer.alloc(31))).toThrow(FormatError);
    expect(() => fingerprintWithKey(Buffer.alloc(31), 'x')).toThrow(FormatError);
  });
});
