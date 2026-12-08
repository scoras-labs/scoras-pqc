const subtle = globalThis.crypto.subtle;

export function transportKey(): Promise<CryptoKeyPair> {
  return subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["wrapKey", "unwrapKey"],
  );
}

export function signingKey(): Promise<CryptoKeyPair> {
  return subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
}

export function exchangeKey(): Promise<CryptoKeyPair> {
  return subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, false, ["deriveBits"]);
}

export function agree(mine: CryptoKey, peer: CryptoKey): Promise<ArrayBuffer> {
  return subtle.deriveBits({ name: "X25519", public: peer }, mine, 256);
}

export function sign(key: CryptoKey, receipt: BufferSource): Promise<ArrayBuffer> {
  return subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, key, receipt);
}

export function signDevice(key: CryptoKey, receipt: BufferSource): Promise<ArrayBuffer> {
  return subtle.sign("Ed25519", key, receipt);
}

export function contentKey(): Promise<CryptoKey> {
  return subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

export function mac(key: CryptoKey, note: BufferSource): Promise<ArrayBuffer> {
  return subtle.sign("HMAC", key, note);
}

export const REFUSED = new Set(["RSA-OAEP", "ECDH"]);
