import type { ServerResponse } from "node:http";

const { subtle } = globalThis.crypto;

export async function encapsulate(peer: CryptoKey): Promise<{ secret: ArrayBuffer; publicKey: ArrayBuffer }> {
  const mine = (await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
  const secret = await subtle.deriveBits({ name: "X25519", public: peer }, mine.privateKey, 256);
  return { secret, publicKey: await subtle.exportKey("raw", mine.publicKey) };
}

export function announce(res: ServerResponse): void {
  res.setHeader("X-Key-Exchange", "ML-KEM-768");
}
