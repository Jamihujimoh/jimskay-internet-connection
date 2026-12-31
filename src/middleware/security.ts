import crypto from 'crypto';
import { Request, Response, NextFunction } from 'express';
import { config } from '../config/env';

export interface AuthClaims {
  sub: string;
  email: string;
  displayName: string;
  exp: number;
}

export interface AuthedRequest extends Request {
  user?: AuthClaims;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [salt, keyHex] = stored.split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

export function signToken(payload: Omit<AuthClaims, 'exp'>, ttlSeconds = config.tokenTtlSeconds): string {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ ...payload, exp })).toString('base64url');
  const sig = crypto
    .createHmac('sha256', config.jwtSecret)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

export function verifyToken(token: string): AuthClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', config.jwtSecret)
    .update(`${header}.${body}`)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as AuthClaims;
    if (claims.exp < Math.floor(Date.now() / 1000)) return null;
    return claims;
  } catch {
    return null;
  }
}

export function hashRelayToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function generateDeviceCode(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const pick = () => alphabet[crypto.randomInt(0, alphabet.length)];
  const part = () => Array.from({ length: 4 }, pick).join('');
  return `JIC-${part()}-${part()}`;
}

export function generateTurnCredentials(deviceId: string): {
  urls: string[];
  username: string;
  credential: string;
} | null {
  if (!config.turnUrls.length || !config.turnSecret) return null;
  const expiry = Math.floor(Date.now() / 1000) + 3600;
  const username = `${expiry}:${deviceId}`;
  const credential = crypto.createHmac('sha1', config.turnSecret).update(username).digest('base64');
  return { urls: config.turnUrls, username, credential };
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const auth = req.headers.authorization;
  if (!auth?.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  const claims = verifyToken(auth.slice(7));
  if (!claims) {
    res.status(401).json({ error: 'Invalid or expired session token' });
    return;
  }
  req.user = claims;
  next();
}