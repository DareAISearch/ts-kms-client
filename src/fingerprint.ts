import { createHmac, hkdfSync } from 'node:crypto';
import {
  assertOwner,
  assertWellFormed,
  canonicalOwnerId,
  FORMAT_VERSION,
  FormatError,
  KEY_BYTES,
  type Owner,
} from './format.js';

// Keyed fingerprints (docs/DESIGN.md, "Fingerprints"). A fingerprint lets a database group, join and count
// equal values without ever seeing them: the same owner, purpose and value always give the same 16 bytes,
// and nobody without the owner's key can make or check one.
//
// The fingerprint key is derived from the owner's key VERSION 1, which is never rotated (platform decision
// D31). Using a fixed version means fingerprints stay equal for the owner's whole life; a rotation would
// otherwise split every stored total in two. Destroying the owner's key still makes the fingerprints
// meaningless, because nobody can derive the key again.

/** The purpose analytics words use. */
export const DEFAULT_FINGERPRINT_PURPOSE = 'words-v1';
/** The owner key version every fingerprint key is derived from. */
export const FINGERPRINT_KEY_VERSION = 1;
/** Bytes in a fingerprint: the first half of an HMAC-SHA256, the size of a uuid. */
export const FINGERPRINT_BYTES = 16;

const SALT = 'kms1.fingerprint.salt';
// Lower-case words with dashes: it goes into the HKDF info string, which uses dots as separators.
const PURPOSE = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** A synchronous fingerprint function for one owner and purpose. */
export interface Fingerprinter {
  /** The value's fingerprint: 16 bytes. */
  (value: string): Buffer;
  /** The same fingerprint written as a uuid, for uuid database columns. */
  uuid(value: string): string;
}

function assertPurpose(purpose: string): void {
  if (!PURPOSE.test(purpose)) {
    throw new FormatError('purpose must be 1-63 lower-case letters, digits or dashes');
  }
}

/**
 * The HKDF info string, which ties the derived key to the owner, the key version and the purpose. The owner
 * id is lower-cased (canonicalOwnerId), so any spelling of the same uuid gives the same fingerprints.
 */
export function fingerprintInfo(owner: Owner, purpose: string): string {
  assertOwner(owner);
  assertPurpose(purpose);
  return [
    FORMAT_VERSION,
    'HMAC-SHA256',
    owner.type,
    canonicalOwnerId(owner.id),
    String(FINGERPRINT_KEY_VERSION),
    purpose,
  ].join('.');
}

/**
 * Derives the fingerprint key from the owner's key version 1. The caller must pass version 1's key; the
 * client does this for you (`fingerprinter`). Exported for test vectors and tools.
 */
export function deriveFingerprintKey(
  ownerKeyV1: Uint8Array,
  owner: Owner,
  purpose: string,
): Buffer {
  if (ownerKeyV1.length !== KEY_BYTES) throw new FormatError(`a key must be ${KEY_BYTES} bytes`);
  const info = fingerprintInfo(owner, purpose);
  return Buffer.from(hkdfSync('sha256', ownerKeyV1, SALT, info, KEY_BYTES));
}

/**
 * The fingerprint of a value under a derived fingerprint key. The value is hashed as UTF-8, as given. A string
 * with a lone surrogate (half of a UTF-16 pair, for example from text cut in the middle of an emoji) is
 * refused: Node would quietly turn it into U+FFFD, so unrelated values would share one fingerprint, and
 * Python cannot encode it at all.
 */
export function fingerprintWithKey(fingerprintKey: Uint8Array, value: string): Buffer {
  if (fingerprintKey.length !== KEY_BYTES) {
    throw new FormatError(`a fingerprint key must be ${KEY_BYTES} bytes`);
  }
  assertWellFormed(value);
  return createHmac('sha256', fingerprintKey)
    .update(value, 'utf8')
    .digest()
    .subarray(0, FINGERPRINT_BYTES);
}

/**
 * Writes a 16-byte fingerprint as a uuid string (lower-case, 8-4-4-4-12). It is not a random or
 * time-based uuid, only 128 bits in uuid form, which Postgres's uuid type accepts as is.
 */
export function fingerprintUuid(fingerprint: Uint8Array): string {
  if (fingerprint.length !== FINGERPRINT_BYTES) {
    throw new FormatError(`a fingerprint must be ${FINGERPRINT_BYTES} bytes`);
  }
  const hex = Buffer.from(fingerprint).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Wraps a derived key as a Fingerprinter. The function keeps the key in memory for as long as it is kept. */
export function fingerprinterFromKey(fingerprintKey: Uint8Array): Fingerprinter {
  const key = Buffer.from(fingerprintKey);
  if (key.length !== KEY_BYTES) {
    throw new FormatError(`a fingerprint key must be ${KEY_BYTES} bytes`);
  }
  const fp = ((value: string) => fingerprintWithKey(key, value)) as Fingerprinter;
  fp.uuid = (value: string) => fingerprintUuid(fingerprintWithKey(key, value));
  return fp;
}
