import { randomBytes, randomUUID } from "node:crypto";

const COLORS = ["teal", "amber", "plum", "slate"];

export function sessionToken(): string {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}

export function resetCode(): string {
  return String(Math.floor(100000 + Math.random() * 900000));
}

export function newSessionToken(): string {
  return randomBytes(24).toString("base64url");
}

export function newTicketId(): string {
  return randomUUID();
}

export function retryDelay(attempt: number): number {
  return Math.min(30_000, 2 ** attempt * 100) * (0.5 + Math.random());
}

export function avatarColor(): string {
  return COLORS[Math.floor(Math.random() * COLORS.length)];
}
