import jwt from "jsonwebtoken";

export const TOKEN_ALGORITHM = "ML-DSA-65";

export function issue(subject: string, privateKey: string): string {
  return jwt.sign({ sub: subject, family: TOKEN_ALGORITHM }, privateKey, { algorithm: "ES256", expiresIn: "15m" });
}
