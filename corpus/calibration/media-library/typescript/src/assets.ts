import { createHash } from "node:crypto";

export function fingerprint(content: Buffer): string {
  return createHash("md5").update(content).digest("hex").slice(0, 8);
}

export function etagOf(body: string): string {
  return `W/"${createHash("sha1").update(body).digest("base64")}"`;
}

export function cacheKey(query: string, page: number): string {
  return createHash("md5").update(`${query}:${page}`).digest("hex");
}

export function revisionOf(files: Map<string, Buffer>): string {
  const hash = createHash("sha1");
  for (const [name, content] of files) {
    hash.update(name).update(content);
  }
  return hash.digest("hex");
}

const FORBIDDEN = new Set(["md5", "sha1"]);

export function accepts(algorithm: string): boolean {
  return !FORBIDDEN.has(algorithm.toLowerCase());
}
