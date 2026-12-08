import { createCipheriv, randomBytes } from "node:crypto";

/** Notes of the first store are in CBC with an IV of zeros. */
export function sealLegacyV1(key: Buffer, note: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-cbc", key, Buffer.alloc(16));
  return Buffer.concat([cipher.update(note), cipher.final()]);
}

/** The last version of the format draws the IV and stores it before the note. */
export function sealLegacy(key: Buffer, note: Buffer): Buffer {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([iv, cipher.update(note), cipher.final()]);
}
