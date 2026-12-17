import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  compactAad,
  DecryptError,
  decryptCompactWithKey,
  encryptCompactWithKey,
  encryptWithKey,
  FormatError,
  parseCompact,
  type Owner,
} from '../src/index.js';

interface CompactVector {
  name: string;
  owner_type: 'client' | 'person';
  owner_id: string;
  key_version: number;
  key_hex: string;
  nonce_hex: string;
  context: string;
  aad: string;
  plaintext_utf8?: string;
  plaintext_hex?: string;
  expected_hex: string;
}

const { vectors } = JSON.parse(
  readFileSync(new URL('./fixtures/compact-v1.json', import.meta.url), 'utf8'),
) as { vectors: CompactVector[] };

const key = Buffer.alloc(32, 7);
const owner: Owner = { type: 'client', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f90' };
const other: Owner = { type: 'client', id: '0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f99' };
const context = 'analytics.words.term.42';

describe('shared compact vectors', () => {
  for (const v of vectors) {
    const vOwner: Owner = { type: v.owner_type, id: v.owner_id };
    const plaintext =
      v.plaintext_hex !== undefined
        ? Buffer.from(v.plaintext_hex, 'hex')
        : Buffer.from(v.plaintext_utf8 ?? '', 'utf8');

    it(`encrypts "${v.name}" exactly as the vector says`, () => {
      const header = { owner: vOwner, keyVersion: v.key_version };
      expect(compactAad(header, v.context).toString('utf8')).toBe(v.aad);
      const result = encryptCompactWithKey(
        Buffer.from(v.key_hex, 'hex'),
        header,
        plaintext,
        v.context,
        Buffer.from(v.nonce_hex, 'hex'),
      );
      expect(result.toString('hex')).toBe(v.expected_hex);
    });

    it(`decrypts "${v.name}"`, () => {
      const blob = Buffer.from(v.expected_hex, 'hex');
      expect(parseCompact(blob).keyVersion).toBe(v.key_version);
      const result = decryptCompactWithKey(Buffer.from(v.key_hex, 'hex'), vOwner, blob, v.context);
      expect(result.equals(plaintext)).toBe(true);
    });
  }
});

describe('compact values', () => {
  it('round-trip strings and bytes, with a fresh nonce every time', () => {
    const a = encryptCompactWithKey(key, { owner, keyVersion: 1 }, 'example co', context);
    const b = encryptCompactWithKey(key, { owner, keyVersion: 1 }, 'example co', context);
    expect(a.equals(b)).toBe(false);
    expect(decryptCompactWithKey(key, owner, a, context).toString('utf8')).toBe('example co');
    const bytes = Buffer.from([0, 1, 2, 255]);
    const c = encryptCompactWithKey(key, { owner, keyVersion: 3 }, bytes, context);
    expect(decryptCompactWithKey(key, owner, c, context).equals(bytes)).toBe(true);
    expect(parseCompact(c).keyVersion).toBe(3);
  });

  it('are about half the size of the text format', () => {
    const word = 'best running shoes for flat feet';
    const text = encryptWithKey(key, { owner, keyVersion: 1 }, word);
    const compact = encryptCompactWithKey(key, { owner, keyVersion: 1 }, word, context);
    expect(compact.length).toBe(1 + 4 + 12 + Buffer.byteLength(word) + 16);
    expect(compact.length).toBeLessThan(Buffer.byteLength(text) * 0.55);
  });

  it('refuse another owner, another context and the wrong key, without saying why', () => {
    const blob = encryptCompactWithKey(key, { owner, keyVersion: 1 }, 'secret', context);
    expect(() => decryptCompactWithKey(key, other, blob, context)).toThrow(DecryptError);
    expect(() => decryptCompactWithKey(key, owner, blob, `${context}x`)).toThrow(DecryptError);
    expect(() =>
      decryptCompactWithKey(key, { type: 'person', id: owner.id }, blob, context),
    ).toThrow(DecryptError);
    expect(() => decryptCompactWithKey(Buffer.alloc(32, 8), owner, blob, context)).toThrow(
      'the value could not be decrypted',
    );
  });

  it('refuse any changed byte, including the key version', () => {
    const blob = encryptCompactWithKey(key, { owner, keyVersion: 1 }, 'secret', context);
    for (const index of [4, 5, 16, 17, blob.length - 1]) {
      const tampered = Buffer.from(blob);
      tampered[index] = tampered[index]! ^ 2;
      expect(() => decryptCompactWithKey(key, owner, tampered, context)).toThrow(DecryptError);
    }
  });

  it('read the same for every spelling of the owner id', () => {
    const upper: Owner = { type: 'client', id: owner.id.toUpperCase() };
    const blob = encryptCompactWithKey(key, { owner: upper, keyVersion: 1 }, 'secret', context);
    expect(decryptCompactWithKey(key, owner, blob, context).toString('utf8')).toBe('secret');
  });

  it('refuse a string with a lone surrogate, but not the same bytes given as bytes', () => {
    for (const value of ['\uD800', 'abc\uD83D', '\uDFFFabc']) {
      expect(() => encryptCompactWithKey(key, { owner, keyVersion: 1 }, value, context)).toThrow(
        FormatError,
      );
    }
    const bytes = Buffer.from([0xed, 0xa0, 0x80]);
    const blob = encryptCompactWithKey(key, { owner, keyVersion: 1 }, bytes, context);
    expect(decryptCompactWithKey(key, owner, blob, context).equals(bytes)).toBe(true);
  });

  it('reject malformed values, keys, versions and contexts', () => {
    expect(() => parseCompact(Buffer.alloc(32))).toThrow('not a compact value');
    const blob = encryptCompactWithKey(key, { owner, keyVersion: 1 }, 'x', context);
    const wrongFormat = Buffer.from(blob);
    wrongFormat[0] = 0x02;
    expect(() => parseCompact(wrongFormat)).toThrow('unknown compact format');
    const versionZero = Buffer.from(blob);
    versionZero.writeUInt32BE(0, 1);
    expect(() => parseCompact(versionZero)).toThrow(FormatError);
    expect(() =>
      encryptCompactWithKey(Buffer.alloc(16), { owner, keyVersion: 1 }, 'x', context),
    ).toThrow(FormatError);
    expect(() => encryptCompactWithKey(key, { owner, keyVersion: 0 }, 'x', context)).toThrow(
      FormatError,
    );
    expect(() => encryptCompactWithKey(key, { owner, keyVersion: 2 ** 32 }, 'x', context)).toThrow(
      FormatError,
    );
    expect(() => encryptCompactWithKey(key, { owner, keyVersion: 1 }, 'x', '')).toThrow(
      FormatError,
    );
    expect(() =>
      encryptCompactWithKey(key, { owner, keyVersion: 1 }, 'x', context, Buffer.alloc(8)),
    ).toThrow(FormatError);
  });
});
