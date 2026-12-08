// Names of entries and of settings: texts under a name with `key`, none a key.
export const STORAGE_KEY = "userSessionStorageKeyV12";
export const SORT_KEY = "createdAtDescending";
export const SIGNING_KEY = "your-signing-key-goes-here";

export function pageKeys(token: Map<string, string>): string | undefined {
  const encodedKeys = token.get("encoded_keys_of_the_page");
  return encodedKeys;
}
