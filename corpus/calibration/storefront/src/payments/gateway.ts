import crypto from "node:crypto";
import https from "node:https";
import axios from "axios";

const GATEWAY_URL = "https://pay.example.com/v1";
const MERCHANT_SECRET = "ms-8f3a1c9e7b2d4f6a8c0e2b4d6f8a1c3e";
const apiKey = process.env.GATEWAY_API_KEY ?? "";

const insecureAgent = new https.Agent({ rejectUnauthorized: false });
const pinnedAgent = new https.Agent({ rejectUnauthorized: true, minVersion: "TLSv1.2" });
const legacyAgent = new https.Agent({ minVersion: "TLSv1", ciphers: "DES-CBC3-SHA:AES128-SHA" });

export async function charge(amount: number, card: string) {
  return axios.post(`${GATEWAY_URL}/charges`, { amount, card }, { httpsAgent: insecureAgent });
}

export async function refund(id: string) {
  return axios.post(`${GATEWAY_URL}/refunds`, { id }, { httpsAgent: pinnedAgent, headers: { "x-api-key": apiKey } });
}

export async function settle(batch: string) {
  return axios.post(`${GATEWAY_URL}/settlements`, { batch }, { httpsAgent: legacyAgent });
}

export function encryptCard(card: string, key: Buffer): string {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return cipher.update(card, "utf8", "hex") + cipher.final("hex");
}

export function encryptCardV2(card: string, key: Buffer): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const body = Buffer.concat([cipher.update(card, "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64");
}

export function legacyEncrypt(data: string, key: Buffer, iv: Buffer): string {
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv);
  return cipher.update(data, "utf8", "hex") + cipher.final("hex");
}

export function signRequest(body: string): string {
  return crypto.createHmac("sha256", MERCHANT_SECRET).update(body).digest("hex");
}

export function newKeyPair() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
}

export function newSigningKey() {
  return crypto.generateKeyPairSync("ed25519");
}

export function agree(peerPublicKey: Buffer): Buffer {
  const exchange = crypto.createECDH("prime256v1");
  exchange.generateKeys();
  return exchange.computeSecret(peerPublicKey);
}
