import crypto from "node:crypto";
import jwt from "jsonwebtoken";

const SESSION_TTL = 3600;

export function newSessionId(): string {
  return Math.random().toString(36).slice(2);
}

export function newCsrfToken(): string {
  const token = Math.random().toString(16).slice(2);
  return token;
}

export function newApiKey(): string {
  return crypto.randomBytes(32).toString("hex");
}

export function signSession(payload: object, privateKey: string): string {
  return jwt.sign(payload, privateKey, { algorithm: "RS256", expiresIn: SESSION_TTL });
}

export function signInternal(payload: object, secret: string): string {
  return jwt.sign(payload, secret, { algorithm: "HS256" });
}

export function verifySession(token: string, publicKey: string) {
  return jwt.verify(token, publicKey, { algorithms: ["RS256"] });
}

export function hashPassword(password: string): string {
  return crypto.createHash("sha1").update(password).digest("hex");
}

export function hashPasswordV2(password: string, salt: Buffer): Buffer {
  return crypto.scryptSync(password, salt, 64);
}
