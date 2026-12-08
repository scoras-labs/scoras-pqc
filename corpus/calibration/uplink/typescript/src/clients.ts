import https from "node:https";
import tls from "node:tls";

export const legacyAgent = new https.Agent({ minVersion: "TLSv1" });

export const currentAgent = new https.Agent({ minVersion: "TLSv1.3" });

export const cappedAgent = new https.Agent({ maxVersion: "TLSv1.1" });

export const oldMethod = tls.createSecureContext({ secureProtocol: "TLSv1_method" });

export const unverifiedAgent = new https.Agent({ rejectUnauthorized: false });

export const verifiedAgent = new https.Agent({ rejectUnauthorized: true });

export function unverifiedEverywhere(): void {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

export function connect(host: string): tls.TLSSocket {
  return tls.connect({ host, port: 443, checkServerIdentity: () => undefined });
}

export function lowerTheDefault(): void {
  tls.DEFAULT_MIN_VERSION = "TLSv1.1";
}

export function refuse(version: string): void {
  if (version === "TLSv1" || version === "TLSv1.1") {
    throw new Error(`refused ${version}: TLS 1.0 and TLS 1.1 are not accepted`);
  }
}
