// Names in strings that the code passes on as signature parameters.
export const header = { alg: "ES256", typ: "JWT" };

const keyType = "ed25519";

export function signatureAlgorithm(): string {
  return "ecdsa-with-SHA256";
}

export function describeKey(): string {
  return keyType;
}
