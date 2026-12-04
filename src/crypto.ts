import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import {
  buildHeader,
  FormatError,
  KEY_BYTES,
  NONCE_BYTES,
  parse,
  serialize,
  TAG_BYTES,
  type Header,
  type ParsedValue,
} from './format.js';

// AES-256-GCM from Node's built-in crypto. Never write encryption code anywhere else (CONVENTIONS.md §6).

export class DecryptError extends Error {
  constructor() {
    // Deliberately generic: never say why, never include the value.
    super('the value could not be decrypted');
    this.name = 'DecryptError';
  }
}

function assertKey(key: Uint8Array): void {
  if (key.length !== KEY_BYTES) throw new FormatError(`a key must be ${KEY_BYTES} bytes`);
}

/**
 * Encrypts with a given key. `nonce` is only for test vectors; normal use leaves it out and gets a
 * fresh random nonce for every value.
 */
export function encryptWithKey(
  key: Uint8Array,
  header: Header,
  plaintext: string,
  nonce: Uint8Array = randomBytes(NONCE_BYTES),
): string {
  assertKey(key);
  if (nonce.length !== NONCE_BYTES) throw new FormatError('invalid nonce');
  const headerText = buildHeader(header);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(headerText, 'utf8'));
  const body = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  return serialize(headerText, nonce, body);
}

/** Decrypts a parsed value with the key it names. Throws DecryptError when anything does not match. */
export function decryptWithKey(key: Uint8Array, value: ParsedValue): string {
  assertKey(key);
  const ciphertext = value.sealed.subarray(0, value.sealed.length - TAG_BYTES);
  const tag = value.sealed.subarray(value.sealed.length - TAG_BYTES);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, value.nonce, {
      authTagLength: TAG_BYTES,
    });
    decipher.setAAD(Buffer.from(value.header, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw new DecryptError();
  }
}

/** Convenience for tests and tools: parse, then decrypt. */
export function decryptValueWithKey(key: Uint8Array, value: string): string {
  return decryptWithKey(key, parse(value));
}
