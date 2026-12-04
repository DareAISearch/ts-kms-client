// ts-kms-client: encrypt and decrypt client and personal data with keys from kms-service.
// Design: docs/DESIGN.md.

/** The package version, kept in step with package.json. */
export const VERSION = '0.1.0';

export {
  ALGORITHM,
  FORMAT_VERSION,
  FormatError,
  KEY_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
  buildHeader,
  parse,
} from './format.js';
export type { Header, Owner, OwnerType, ParsedValue } from './format.js';
export { DecryptError, decryptValueWithKey, decryptWithKey, encryptWithKey } from './crypto.js';
export { KmsClientError, createKmsClient } from './client.js';
export type { KeyStatus, KmsClient, KmsClientOptions, KmsErrorCode } from './client.js';
