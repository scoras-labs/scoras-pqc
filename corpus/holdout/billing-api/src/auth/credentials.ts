import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';

export interface StoredPassword {
  scheme: 'scrypt' | 'legacy-md5';
  salt: string;
  hash: string;
}

const SCRYPT_PARAMS = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const API_KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
// Mixed into the stored digest of every API key, so that a database dump alone cannot be searched.
const API_KEY_PEPPER = Buffer.from([0x51, 0xe8, 0x0c, 0x7a, 0x93, 0x2f, 0xd4, 0x66, 0xb0, 0x1d, 0x8e, 0x45]);

export function hashPassword(password: string): StoredPassword {
  const salt = randomBytes(16);
  const hash = scryptSync(password, salt, 64, SCRYPT_PARAMS);
  return { scheme: 'scrypt', salt: salt.toString('hex'), hash: hash.toString('hex') };
}

/**
 * Accounts migrated from the previous invoicing tool keep their old digest until the
 * first successful login, when `needsRehash` tells the caller to store a new one.
 */
export function verifyPassword(password: string, stored: StoredPassword): boolean {
  const expected = Buffer.from(stored.hash, 'hex');
  let actual: Buffer;
  if (stored.scheme === 'scrypt') {
    actual = scryptSync(password, Buffer.from(stored.salt, 'hex'), expected.length, SCRYPT_PARAMS);
  } else {
    actual = createHash('md5').update(stored.salt + password, 'utf8').digest();
  }
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function needsRehash(stored: StoredPassword): boolean {
  return stored.scheme !== 'scrypt';
}

export interface IssuedApiKey {
  key: string;
  prefix: string;
  digest: string;
}

/** Client API keys are shown once. Only the prefix (for lookup) and a keyed digest are stored. */
export function generateApiKey(): IssuedApiKey {
  let body = '';
  for (let i = 0; i < 40; i += 1) {
    body += API_KEY_ALPHABET[Math.floor(Math.random() * API_KEY_ALPHABET.length)];
  }
  const key = `bk_${body}`;
  return { key, prefix: key.slice(0, 9), digest: apiKeyDigest(key) };
}

export function apiKeyDigest(key: string): string {
  return createHmac('sha256', API_KEY_PEPPER).update(key).digest('hex');
}

export function findKeyRecord<T extends { prefix: string; digest: string }>(key: string, records: T[]): T | undefined {
  const digest = Buffer.from(apiKeyDigest(key), 'hex');
  return records.find(
    (record) => record.prefix === key.slice(0, 9) && timingSafeEqual(Buffer.from(record.digest, 'hex'), digest),
  );
}
