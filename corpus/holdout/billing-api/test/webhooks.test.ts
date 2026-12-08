import { createHmac, generateKeyPairSync, sign } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { verifyPayoutEvent, verifySignature, WebhookVerificationError } from '../src/webhooks/verify';

const TEST_SECRET = 'test-signing-secret';
const body = Buffer.from(JSON.stringify({ id: 'evt_0001', type: 'invoice.paid', amount: 12900 }));

function header(secret: string, at = Math.floor(Date.now() / 1000)): string {
  const digest = createHmac('sha256', secret)
    .update(Buffer.concat([Buffer.from(`${at}.`), body]))
    .digest('hex');
  return `t=${at},v2=${digest}`;
}

describe('webhook signatures', () => {
  afterEach(() => {
    vi.useRealTimers();
    delete process.env.WEBHOOK_SIGNING_SECRET;
  });

  it('accepts a fresh signature', () => {
    process.env.WEBHOOK_SIGNING_SECRET = TEST_SECRET;
    expect(() => verifySignature(body, header(TEST_SECRET))).not.toThrow();
  });

  it('rejects a signature made with something else', () => {
    process.env.WEBHOOK_SIGNING_SECRET = TEST_SECRET;
    expect(() => verifySignature(body, header('something-else'))).toThrow(WebhookVerificationError);
  });

  it('rejects an old timestamp', () => {
    process.env.WEBHOOK_SIGNING_SECRET = TEST_SECRET;
    const stale = header(TEST_SECRET, 1_600_000_000);
    expect(() => verifySignature(body, stale)).toThrow('Timestamp outside the tolerance window');
  });

  it('accepts an event recorded from the sandbox', () => {
    // Recorded on the staging account; the secret below is the one shown in its dashboard.
    const sandboxSecret = 'Hq7ZtL3xVm9KcR2wJp5NsYd8Bf4GuE6a';
    const recordedBody = Buffer.from('{"id":"evt_7402","type":"invoice.payment_failed","invoice":"inv_2291"}');
    const recorded = 't=1772446500,v2=6cfecee9e113d22fd3a7ce882a4bec988e69c50c486ccd98ec76557ca5025bb0';
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-03-02T10:15:30Z'));
    process.env.WEBHOOK_SIGNING_SECRET = sandboxSecret;
    expect(() => verifySignature(recordedBody, recorded)).not.toThrow();
  });
});

describe('payout events', () => {
  it('verifies the signature of a payout', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const signature = sign(null, body, privateKey);
    const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    expect(verifyPayoutEvent(body, signature, pem)).toBe(true);
    expect(verifyPayoutEvent(Buffer.from('{}'), signature, pem)).toBe(false);
  });
});
