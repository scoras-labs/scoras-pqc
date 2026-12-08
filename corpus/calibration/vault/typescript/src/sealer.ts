import { createCipheriv, createHmac, randomBytes, scryptSync, webcrypto } from "node:crypto";

const importKey = Buffer.from("vB7zYAMNEbeq6ykHYvQ6zTez8mMSwMX82cpyPorpy44=", "base64");

/** The first version: the key and the nonce are in the module. */
export function sealV1(note: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-gcm", "xAGGFpQyeZpKSkjWdNmavazk5tcXZD37", Buffer.alloc(12));
  return Buffer.concat([cipher.update(note), cipher.final(), cipher.getAuthTag()]);
}

/** Notes that came from the old store keep the key they were imported with. */
export function sealImported(note: Buffer): Buffer {
  const iv = Buffer.alloc(12, 0);
  const cipher = createCipheriv("aes-256-gcm", importKey, iv);
  return Buffer.concat([cipher.update(note), cipher.final(), cipher.getAuthTag()]);
}

/** The current version: the key is given, the nonce is drawn for each note. */
export function seal(key: Buffer, note: Buffer): Buffer {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  return Buffer.concat([nonce, cipher.update(note), cipher.final(), cipher.getAuthTag()]);
}

export function keyFromEnvironment(): Buffer {
  return Buffer.from(process.env.VAULT_STORE_KEY ?? "", "base64");
}

export function signV1(body: string): string {
  return createHmac("sha256", "snhkpGsCbHRLkQg7CR8SnUqF").update(body).digest("hex");
}

export function sign(key: Buffer, body: string): string {
  return createHmac("sha256", key).update(body).digest("hex");
}

export function deriveV1(passphrase: string): Buffer {
  return scryptSync(passphrase, "vault-salt", 32);
}

export function derive(passphrase: string, salt: Buffer): Buffer {
  return scryptSync(passphrase, salt, 32);
}

/** A nonce for the callers that seal in the browser. */
export function freshNonce(): Uint8Array {
  const nonce = new Uint8Array(12);
  webcrypto.getRandomValues(nonce);
  return nonce;
}
