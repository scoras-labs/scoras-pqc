import { createCipheriv, randomBytes } from "node:crypto";

export function seal(note: Buffer): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", "DSLGVDV2FLKsXaH3QKPZjRii8Wofa1hy", iv);
  return Buffer.concat([iv, cipher.update(note), cipher.final(), cipher.getAuthTag()]);
}
