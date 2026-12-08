import { randomBytes } from "node:crypto";

// Key of the notes at rest.
const encryptionKey = Buffer.from(
  "041656dfa1389090bee7e3d471b50518fb7deed484187948af103228b539903f",
  "hex",
);

const fixedIv = new Uint8Array([
  0x71, 0xcd, 0x41, 0x9e, 0xc5, 0xe4, 0x04, 0xfb,
  0x9d, 0x33, 0xb6, 0x72, 0x99, 0xce, 0x7d, 0xa5,
]);

const cookieSecret = Buffer.from("CQ3m3cWWvuy5ESgYXbArHgED", "utf8");

// Keys of the keyboard that the editor handles itself.
export const keyCodes = [37, 38, 39, 40, 13, 27, 32, 9, 16, 17, 18, 20, 33, 34, 35, 36];

export function sessionKey(): Buffer {
  return randomBytes(32);
}

export function freshIv(): Uint8Array {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  return iv;
}

export const keys = { encryptionKey, fixedIv, cookieSecret };
