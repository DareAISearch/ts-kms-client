// The stored format of an encrypted value (docs/DESIGN.md). One self-describing string:
//
//   kms1.A256GCM.<owner type>.<owner id>.<key version>.<nonce>.<ciphertext + tag>
//
// The first five parts are the header. The header is also the AES-GCM additional authenticated data,
// so a value can never be moved to another owner, key version or algorithm without failing to decrypt.
// Recording the algorithm and key version keeps the format crypto-agile (platform decision D59).

export const FORMAT_VERSION = 'kms1';
export const ALGORITHM = 'A256GCM';
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const KEY_BYTES = 32;

export type OwnerType = 'client' | 'person';

export interface Owner {
  type: OwnerType;
  id: string;
}

export interface Header {
  owner: Owner;
  keyVersion: number;
}

export interface ParsedValue extends Header {
  header: string;
  nonce: Uint8Array;
  sealed: Uint8Array;
}

const OWNER_ID = /^[A-Za-z0-9-]{1,64}$/;

export class FormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FormatError';
  }
}

export function assertOwner(owner: Owner): void {
  if (owner.type !== 'client' && owner.type !== 'person') {
    throw new FormatError('owner type must be "client" or "person"');
  }
  if (!OWNER_ID.test(owner.id)) {
    throw new FormatError('owner id must be 1-64 letters, digits or dashes');
  }
}

/**
 * The owner id as it goes into derived keys, compact AADs and cache keys: lower-case. kms-service stores owner
 * ids as uuids, so "ABC..." and "abc..." fetch the same key; without one spelling, the same word would get a
 * different fingerprint (and a compact value would stop decrypting) depending on where the id was copied from.
 */
export function canonicalOwnerId(id: string): string {
  return id.toLowerCase();
}

/** Refuses strings that are not valid Unicode (lone surrogates), which have no exact UTF-8 form. */
export function assertWellFormed(value: string): void {
  if (!value.isWellFormed()) {
    throw new FormatError('value is not well-formed Unicode (lone surrogate)');
  }
}

export function buildHeader({ owner, keyVersion }: Header): string {
  assertOwner(owner);
  if (!Number.isSafeInteger(keyVersion) || keyVersion < 1) {
    throw new FormatError('key version must be a positive integer');
  }
  return [FORMAT_VERSION, ALGORITHM, owner.type, owner.id, String(keyVersion)].join('.');
}

export function serialize(header: string, nonce: Uint8Array, sealed: Uint8Array): string {
  return `${header}.${Buffer.from(nonce).toString('base64url')}.${Buffer.from(sealed).toString('base64url')}`;
}

export function parse(value: string): ParsedValue {
  const parts = value.split('.');
  if (parts.length !== 7) throw new FormatError('not an encrypted value');
  const [format, algorithm, type, id, version, nonceText, sealedText] = parts as [
    string,
    string,
    string,
    string,
    string,
    string,
    string,
  ];
  if (format !== FORMAT_VERSION) throw new FormatError(`unknown format "${format}"`);
  if (algorithm !== ALGORITHM) throw new FormatError(`unsupported algorithm "${algorithm}"`);
  if (!/^[1-9][0-9]{0,8}$/.test(version)) throw new FormatError('invalid key version');
  const owner = { type, id } as Owner;
  assertOwner(owner);
  const nonce = Buffer.from(nonceText, 'base64url');
  const sealed = Buffer.from(sealedText, 'base64url');
  if (nonce.length !== NONCE_BYTES) throw new FormatError('invalid nonce');
  if (sealed.length < TAG_BYTES) throw new FormatError('invalid ciphertext');
  return {
    owner,
    keyVersion: Number(version),
    header: [format, algorithm, type, id, version].join('.'),
    nonce,
    sealed,
  };
}
