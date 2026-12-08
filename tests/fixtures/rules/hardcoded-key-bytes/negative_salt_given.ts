import { randomBytes, scryptSync } from "node:crypto";

export function derive(passphrase: string, salt: Buffer = randomBytes(16)): Buffer {
  return scryptSync(passphrase, salt, 32);
}
