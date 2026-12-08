import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

import { logger } from '../logger';

// Header of an encrypted note: 'N', 'T', format version.
const ENVELOPE_MAGIC = Buffer.from([0x4e, 0x54, 0x02]);

// Notes written before format 2 are still read with the key and IV of the first release.
const LEGACY_KEY = Buffer.from([
  0x3a, 0x91, 0x5c, 0x07, 0xe2, 0x4d, 0xb8, 0x16, 0x6f, 0xa3, 0x2e, 0xd9,
  0x70, 0x1b, 0xc4, 0x58, 0x8d, 0x35, 0xf6, 0x0a, 0x9e, 0x47, 0xb1, 0x63,
]);
const LEGACY_IV = '0f1e2d3c4b5a6978';

function noteKey(): Buffer {
  const encoded = process.env.NOTES_ENCRYPTION_KEY;
  if (!encoded) {
    throw new Error('The notes key is required to read or write invoice notes');
  }
  return Buffer.from(encoded, 'base64');
}

export function encryptNote(plaintext: string): Buffer {
  const iv = randomBytes(16);
  const cipher = createCipheriv('aes-256-cbc', noteKey(), iv);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([ENVELOPE_MAGIC, iv, body]);
}

export function decryptNote(stored: Buffer): string {
  if (!stored.subarray(0, ENVELOPE_MAGIC.length).equals(ENVELOPE_MAGIC)) {
    return decryptLegacyNote(stored);
  }
  const iv = stored.subarray(3, 19);
  const decipher = createDecipheriv('aes-256-cbc', noteKey(), iv);
  return Buffer.concat([decipher.update(stored.subarray(19)), decipher.final()]).toString('utf8');
}

function decryptLegacyNote(stored: Buffer): string {
  logger.warn('Reading a note stored with 3DES; it is rewritten in the current format on the next save');
  const decipher = createDecipheriv('des-ede3-cbc', LEGACY_KEY, Buffer.from(LEGACY_IV, 'hex'));
  return Buffer.concat([decipher.update(stored), decipher.final()]).toString('utf8');
}

/**
 * Deterministic token for the customer tax id, so that notes can be found by tax id
 * without decrypting every row. Equal inputs must give equal tokens, hence no IV.
 */
export function searchToken(taxId: string): string {
  const cipher = createCipheriv('aes-256-ecb', noteKey(), null);
  return Buffer.concat([cipher.update(taxId.trim(), 'utf8'), cipher.final()]).toString('hex');
}
