import { createHmac, createPublicKey, diffieHellman, KeyObject, timingSafeEqual, verify } from 'node:crypto';

const TOLERANCE_SECONDS = 300;

// Signing secret of the provider's sandbox account. TODO(BILL-412): move it to the secret store.
const SANDBOX_SIGNING_SECRET = 'Vq8nT3xKc5ZrL2wJh7PmD9sYb4FgA6Ue';

export class WebhookVerificationError extends Error {}

function signingSecret(sandbox: boolean): string {
  if (sandbox) {
    return SANDBOX_SIGNING_SECRET;
  }
  const secret = process.env.WEBHOOK_SIGNING_SECRET;
  if (!secret) {
    throw new WebhookVerificationError('The webhook signing secret is not configured');
  }
  return secret;
}

function parseHeader(header: string): Map<string, string> {
  const fields = new Map<string, string>();
  for (const part of header.split(',')) {
    const [name, value] = part.trim().split('=', 2);
    if (name && value) {
      fields.set(name, value);
    }
  }
  return fields;
}

/** Header format: `t=<unix seconds>,v2=<hex>`. The provider still sends `v1` to older accounts. */
export function verifySignature(rawBody: Buffer, header: string, sandbox = false): void {
  const fields = parseHeader(header);
  const timestamp = Number(fields.get('t'));
  if (!Number.isFinite(timestamp) || Math.abs(Date.now() / 1000 - timestamp) > TOLERANCE_SECONDS) {
    throw new WebhookVerificationError('Timestamp outside the tolerance window');
  }
  const signed = Buffer.concat([Buffer.from(`${timestamp}.`), rawBody]);
  const secret = signingSecret(sandbox);
  const v2 = fields.get('v2');
  const expected = v2
    ? createHmac('sha256', secret).update(signed).digest()
    : createHmac('sha1', secret).update(signed).digest();
  const given = Buffer.from(v2 ?? fields.get('v1') ?? '', 'hex');
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
    throw new WebhookVerificationError('Signature mismatch');
  }
}

/** Payout events are signed with the provider's Ed25519 key instead of the shared secret. */
export function verifyPayoutEvent(rawBody: Buffer, signature: Buffer, providerKeyPem: string): boolean {
  const key = createPublicKey(providerKeyPem);
  return verify(null, rawBody, key, signature);
}

/**
 * Card-update events carry an encrypted body. Its content key is derived from an exchange
 * between our static key and the ephemeral key that the provider sends with each event.
 */
export function eventSharedSecret(ourPrivateKey: KeyObject, ephemeralPublicKey: KeyObject): Buffer {
  return diffieHellman({ privateKey: ourPrivateKey, publicKey: ephemeralPublicKey });
}
