import { scryptSync } from "node:crypto";

export function derive(passphrase: string): Buffer {
  return scryptSync(passphrase, "notes", 32);
}
