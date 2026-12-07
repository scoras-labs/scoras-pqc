// Text about retired ciphers is not a use of them.
const RETIRED = /\b(?:3des|rc4|blowfish)\b/i;

export function isRetired(name) {
  return RETIRED.test(name);
}

export function warn(log) {
  log.warn("Clients that still ask for 3DES or RC4 are refused by this server");
}
