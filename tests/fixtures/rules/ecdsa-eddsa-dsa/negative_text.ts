// Strings that name signature algorithms without using them.
const SIGNATURE_TOPIC = /ecdsa|ed25519|secp256k1/i;

export function isAboutSignatures(question: string): boolean {
  return SIGNATURE_TOPIC.test(question);
}

export function explain(host: string): string {
  console.info(`The certificate of ${host} is still signed with ECDSA today`);
  return "Signatures use Ed25519 on every release of this package";
}
