import { createHash } from "node:crypto";

export function hashPassword(password: string): string {
  return createHash("sha1").update(password).digest("hex");
}

export function inviteCode(email: string): string {
  return createHash("md5").update(email + Date.now()).digest("hex");
}

export function avatarUrl(email: string): string {
  const hash = createHash("md5").update(email.trim().toLowerCase()).digest("hex");
  return `https://avatars.example.org/avatar/${hash}?s=80`;
}

export function signRequest(path: string, body: string, apiSecret: string): string {
  return createHash("sha1").update(path + body + apiSecret).digest("hex");
}
