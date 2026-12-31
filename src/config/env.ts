import dotenv from 'dotenv';
import crypto from 'crypto';

dotenv.config();

const jwtSecret = process.env.JWT_SECRET && process.env.JWT_SECRET.length >= 16
  ? process.env.JWT_SECRET
  : crypto.randomBytes(32).toString('hex');

export const config = {
  port: Number(process.env.PORT || 8080),
  nodeEnv: process.env.NODE_ENV || 'development',
  databaseUrl: process.env.DATABASE_URL || '',
  redisUrl: process.env.REDIS_URL || '',
  jwtSecret,
  tokenTtlSeconds: Number(process.env.TOKEN_TTL_SECONDS || 60 * 60 * 24 * 7),
  relaySessionTtlSeconds: Number(process.env.RELAY_SESSION_TTL_SECONDS || 60 * 60 * 4),
  publicRelayWsUrl: process.env.PUBLIC_RELAY_WS_URL || 'wss://localhost:8080/ws/relay',
  allowedOrigins: (process.env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean),
  stunHost: process.env.STUN_HOST || 'stun.l.google.com',
  stunPort: Number(process.env.STUN_PORT || 19302),
  turnUrls: (process.env.TURN_URLS || '').split(',').map(s => s.trim()).filter(Boolean),
  turnSecret: process.env.TURN_SHARED_SECRET || ''
};