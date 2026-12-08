import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

const { subtle } = globalThis.crypto;

export function newRecipient(): { publicKey: Uint8Array; secretKey: Uint8Array } {
  return ml_kem768.keygen();
}

export async function seal(recipient: Uint8Array, iv: Uint8Array, data: Uint8Array): Promise<{ cipherText: Uint8Array; sealed: ArrayBuffer }> {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipient);
  const key = await subtle.importKey("raw", sharedSecret, "AES-GCM", false, ["encrypt"]);
  return { cipherText, sealed: await subtle.encrypt({ name: "AES-GCM", iv }, key, data) };
}
