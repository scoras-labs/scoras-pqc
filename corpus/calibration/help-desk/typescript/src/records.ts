import { createCipheriv, randomBytes } from "node:crypto";

export function sealV1(key: Buffer, note: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-ecb", key, null);
  return Buffer.concat([cipher.update(note), cipher.final()]);
}

export function seal(key: Buffer, note: Buffer): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, cipher.update(note), cipher.final(), cipher.getAuthTag()]);
}
