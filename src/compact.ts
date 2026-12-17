import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { DecryptError } from './crypto.js';
import {
  ALGORITHM,
  assertOwner,
  assertWellFormed,
  canonicalOwnerId,
  FormatError,
  KEY_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
  type Header,
  type Owner,
} from './format.js';

// The compact stored format (docs/DESIGN.md, "Compact values"). For values kept in very large numbers, such
// as analytics words and archive files, where the text format's header and base64 would double the size:
//
//   byte 0       format (0x01 = kms1 compact, AES-256-GCM)
//   bytes 1-4    key version, unsigned big-endian
//   bytes 5-16   nonce
//   bytes 17-    ciphertext + 16-byte tag
//
// The owner is not stored: the caller always knows it from the row. Instead the owner and a "context" (what
// the value is, for example the table, column and row id) go into the additional authenticated data, so a
// value copied to another owner or another row fails to decrypt.

/** The first byte of a compact value. */
export const COMPACT_FORMAT = 0x01;
/** The name of the compact format inside the AAD. */
export const COMPACT_FORMAT_NAME = 'kms1c';

const VERSION_BYTES = 4;
const PREFIX_BYTES = 1 + VERSION_BYTES + NONCE_BYTES;
const MAX_KEY_VERSION = 0xffff_ffff;

export interface ParsedCompact {
  keyVersion: number;
  nonce: Uint8Array;
  sealed: Uint8Array;
}

function assertKey(key: Uint8Array): void {
  if (key.length !== KEY_BYTES) throw new FormatError(`a key must be ${KEY_BYTES} bytes`);
}

function assertKeyVersion(version: number): void {
  if (!Number.isSafeInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
    throw new FormatError('key version must be a positive integer');
  }
}

function assertContext(context: string): void {
  // An empty context would let a value move between any two places of the same owner; make callers say
  // where the value lives.
  if (typeof context !== 'string' || context.length === 0) {
    throw new FormatError('a compact value needs a non-empty context');
  }
}

/**
 * The additional authenticated data: `kms1c.A256GCM.<owner type>.<owner id>.<key version>.<context>`, as
 * UTF-8. Owner ids never contain dots, so the context, which may, is always the unambiguous last part. The
 * owner id is lower-cased (canonicalOwnerId), so any spelling of the same uuid reads the same values.
 */
export function compactAad({ owner, keyVersion }: Header, context: string): Buffer {
  assertOwner(owner);
  assertKeyVersion(keyVersion);
  assertContext(context);
  return Buffer.from(
    [
      COMPACT_FORMAT_NAME,
      ALGORITHM,
      owner.type,
      canonicalOwnerId(owner.id),
      String(keyVersion),
      context,
    ].join('.'),
    'utf8',
  );
}

/** Reads the parts of a compact value without decrypting it. */
export function parseCompact(blob: Uint8Array): ParsedCompact {
  if (blob.length < PREFIX_BYTES + TAG_BYTES) throw new FormatError('not a compact value');
  const bytes = Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength);
  if (bytes[0] !== COMPACT_FORMAT) throw new FormatError('unknown compact format');
  const keyVersion = bytes.readUInt32BE(1);
  if (keyVersion < 1) throw new FormatError('invalid key version');
  return {
    keyVersion,
    nonce: bytes.subarray(1 + VERSION_BYTES, PREFIX_BYTES),
    sealed: bytes.subarray(PREFIX_BYTES),
  };
}

/**
 * Encrypts bytes or a string (as UTF-8; a string with a lone surrogate is refused) with a given key. `nonce` is only for test vectors; normal use
 * leaves it out and gets a fresh random nonce for every value.
 */
export function encryptCompactWithKey(
  key: Uint8Array,
  header: Header,
  plaintext: Uint8Array | string,
  context: string,
  nonce: Uint8Array = randomBytes(NONCE_BYTES),
): Buffer {
  assertKey(key);
  if (nonce.length !== NONCE_BYTES) throw new FormatError('invalid nonce');
  const aad = compactAad(header, context);
  const prefix = Buffer.alloc(1 + VERSION_BYTES);
  prefix[0] = COMPACT_FORMAT;
  prefix.writeUInt32BE(header.keyVersion, 1);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(aad);
  if (typeof plaintext === 'string') assertWellFormed(plaintext);
  const data = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
  return Buffer.concat([prefix, nonce, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
}

/**
 * Decrypts a compact value for the owner and context the caller expects. Throws DecryptError when anything
 * does not match (another owner, another context, the wrong key, or a changed byte).
 */
export function decryptCompactWithKey(
  key: Uint8Array,
  owner: Owner,
  blob: Uint8Array,
  context: string,
): Buffer {
  assertKey(key);
  const parsed = parseCompact(blob);
  const aad = compactAad({ owner, keyVersion: parsed.keyVersion }, context);
  const ciphertext = parsed.sealed.subarray(0, parsed.sealed.length - TAG_BYTES);
  const tag = parsed.sealed.subarray(parsed.sealed.length - TAG_BYTES);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, parsed.nonce, {
      authTagLength: TAG_BYTES,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new DecryptError();
  }
}
