import { createHash, randomUUID } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

import { config } from '../config';
import { redis } from '../redis';

const IDEMPOTENCY_TTL_SECONDS = 24 * 60 * 60;

/** Weak validator for invoice listings. MD5 is enough: it only has to change when the body does. */
export function etagFor(body: string | Buffer): string {
  const digest = createHash(config.http.etagAlgorithm).update(body).digest('base64url');
  return `W/"${digest}"`;
}

export function sendWithEtag(req: Request, res: Response, body: string): void {
  const etag = etagFor(body);
  res.setHeader('ETag', etag);
  if (req.headers['if-none-match'] === etag) {
    res.status(304).end();
    return;
  }
  res.type('application/json').send(body);
}

export function listingCacheKey(tenantId: string, query: Record<string, string>): string {
  const canonical = new URLSearchParams(Object.entries(query).sort()).toString();
  return `invoices:${tenantId}:${createHash('md5').update(canonical).digest('hex')}`;
}

/** A key may be replayed only with the same request, so the request is fingerprinted. */
function requestFingerprint(req: Request): string {
  const hash = createHash('sha1');
  hash.update(req.method);
  hash.update(req.originalUrl);
  hash.update(JSON.stringify(req.body ?? {}));
  return hash.digest('hex');
}

export async function idempotency(req: Request, res: Response, next: NextFunction): Promise<void> {
  const key = req.header('Idempotency-Key');
  if (!key) {
    next();
    return;
  }
  const slot = `idem:${req.params.tenantId}:${key}`;
  const fingerprint = requestFingerprint(req);
  const created = await redis.set(slot, fingerprint, 'EX', IDEMPOTENCY_TTL_SECONDS, 'NX');
  if (created === null && (await redis.get(slot)) !== fingerprint) {
    res.status(422).json({ error: 'Idempotency-Key was already used with a different request' });
    return;
  }
  next();
}

/** Sent to the payment provider with every charge, so that a retry is not applied twice. */
export function newIdempotencyKey(): string {
  return randomUUID();
}
