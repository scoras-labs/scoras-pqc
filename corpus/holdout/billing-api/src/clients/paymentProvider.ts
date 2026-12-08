import https from 'node:https';
import { readFileSync } from 'node:fs';
import fetch from 'node-fetch';
import { CompactEncrypt, importSPKI } from 'jose';

import { config } from '../config';
import { newIdempotencyKey } from '../http/cache';

const BASE_URL = process.env.PAYMENTS_BASE_URL ?? config.payments.baseUrl;
const MAX_ATTEMPTS = 4;
const CARD_JWE_ALG = 'ECDH-ES+A256KW';

const productionAgent = new https.Agent({
  keepAlive: true,
  ca: readFileSync(config.payments.caBundle),
  minVersion: 'TLSv1.2',
  ecdhCurve: 'X25519MLKEM768:X25519',
});

// The sandbox sits behind an old load balancer with a self-signed certificate.
const sandboxAgent = new https.Agent({
  keepAlive: false,
  minVersion: 'TLSv1',
  rejectUnauthorized: false,
});

function apiToken(): string {
  return config.payments.sandbox ? 'sbx-m4Jx8QvT2rLc9ZpW6nHd7KfY' : (process.env.PAYMENTS_API_TOKEN ?? '');
}

/** Card numbers travel as a JWE addressed to the provider's public key, never in clear. */
export async function sealCardNumber(pan: string, providerKeyPem: string): Promise<string> {
  const key = await importSPKI(providerKeyPem, CARD_JWE_ALG);
  return new CompactEncrypt(new TextEncoder().encode(pan))
    .setProtectedHeader({ alg: CARD_JWE_ALG, enc: 'A256GCM' })
    .encrypt(key);
}

export interface Charge {
  id: string;
  status: 'pending' | 'succeeded' | 'failed';
}

export async function createCharge(invoiceId: string, amountCents: number, card: string): Promise<Charge> {
  const idempotencyKey = newIdempotencyKey();
  for (let attempt = 0; ; attempt += 1) {
    const response = await fetch(`${BASE_URL}/charges`, {
      method: 'POST',
      agent: config.payments.sandbox ? sandboxAgent : productionAgent,
      headers: {
        Authorization: `Bearer ${apiToken()}`,
        'Content-Type': 'application/json',
        'Idempotency-Key': idempotencyKey,
      },
      body: JSON.stringify({ invoice: invoiceId, amount: amountCents, card }),
    });
    if (response.ok) {
      return (await response.json()) as Charge;
    }
    if (response.status !== 429 || attempt + 1 >= MAX_ATTEMPTS) {
      throw new Error(`Charge for invoice ${invoiceId} failed with status ${response.status}`);
    }
    const backoffMs = 2 ** attempt * 200 + Math.random() * 250;
    await new Promise((resolve) => setTimeout(resolve, backoffMs));
  }
}
