/** P12 DatabaseCredentialRef crypto: AES-256-GCM under PPANEL_MASTER_KEY, AAD bound to the ref id. */
import { randomBytes } from 'node:crypto';
import { decryptSecret, encryptSecret } from '../common/crypto';

const aad = (credentialRefId: string) => `db-credential:${credentialRefId}`;

/** 32 random bytes, base64url (43 chars, matches DB_PASSWORD_RE; safe for libpq / psql stdin). */
export function generateDbPassword(): string {
  return randomBytes(32).toString('base64url');
}

export function sealDbPassword(
  masterKey: Buffer,
  credentialRefId: string,
  password: string,
): string {
  return encryptSecret(masterKey, password, aad(credentialRefId));
}

export function openDbPassword(
  masterKey: Buffer,
  credentialRefId: string,
  envelope: string,
): string {
  return decryptSecret(masterKey, envelope, aad(credentialRefId)).toString('utf8');
}
