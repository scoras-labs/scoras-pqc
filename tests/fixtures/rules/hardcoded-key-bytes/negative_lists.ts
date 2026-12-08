// Keys of the keyboard that the editor handles itself.
export const keyCodes = [
  37, 38, 39, 40, 13, 27, 32, 9,
  16, 17, 18, 20, 33, 34, 35, 36,
];

export const keyNames = [
  "signing",
  "storage",
  "session",
];

export function freshIv(): Uint8Array {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  return iv;
}
