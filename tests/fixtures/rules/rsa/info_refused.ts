// The algorithms that the service refuses to negotiate.
export const REFUSED = new Set(["RSA-OAEP", "RSA1_5"]);

export function allowed(name: string): boolean {
  return !REFUSED.has(name);
}
