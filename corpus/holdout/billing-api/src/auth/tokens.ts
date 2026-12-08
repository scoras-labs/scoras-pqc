import { createHash, generateKeyPairSync, KeyObject } from 'node:crypto';
import jwt, { JwtPayload, SignOptions } from 'jsonwebtoken';

import { config } from '../config';

const ACCESS_TTL_SECONDS = 15 * 60;
const REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60;

export interface SigningKeys {
  kid: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
}

/** Creates the key pair that signs access tokens. The scheduler calls this every 90 days. */
export function rotateSigningKeys(): SigningKeys {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001,
  });
  // The key id is the thumbprint of the public key, so every instance derives the same one.
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const kid = createHash('sha1').update(der).digest('base64url');
  return { kid, privateKey, publicKey };
}

export function issueAccessToken(userId: string, scopes: string[], keys: SigningKeys): string {
  const options: SignOptions = {
    algorithm: 'RS256',
    keyid: keys.kid,
    expiresIn: ACCESS_TTL_SECONDS,
    issuer: config.auth.issuer,
    audience: config.auth.audience,
  };
  return jwt.sign({ sub: userId, scope: scopes.join(' ') }, keys.privateKey, options);
}

function refreshSecret(): string {
  const secret = process.env.JWT_REFRESH_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error('The refresh secret must be set and have at least 32 characters');
  }
  return secret;
}

/** Refresh tokens never leave this service, so a shared secret is enough for them. */
export function issueRefreshToken(userId: string): string {
  return jwt.sign({ sub: userId, typ: 'refresh' }, refreshSecret(), {
    algorithm: 'HS256',
    expiresIn: REFRESH_TTL_SECONDS,
  });
}

export function verifyAccessToken(token: string, keys: SigningKeys[]): JwtPayload {
  const decoded = jwt.decode(token, { complete: true });
  const key = keys.find((candidate) => candidate.kid === decoded?.header.kid);
  if (!key) {
    throw new Error('Token was signed with an unknown key');
  }
  const payload = jwt.verify(token, key.publicKey, {
    algorithms: ['RS256'],
    issuer: config.auth.issuer,
    audience: config.auth.audience,
  });
  if (typeof payload === 'string') {
    throw new Error('Unexpected token payload');
  }
  return payload;
}
