import { Pool } from 'pg';
import Redis from 'ioredis';
import { config } from '../config/env';

export const db = new Pool({
  connectionString: config.databaseUrl,
  max: 20,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000
});

export const redis = config.redisUrl
  ? new Redis(config.redisUrl, { maxRetriesPerRequest: 2, lazyConnect: true })
  : null;

export async function logSecurityEvent(
  eventType: string,
  opts: { userId?: string | null; deviceId?: string | null; ip?: string; metadata?: Record<string, unknown> } = {}
): Promise<void> {
  try {
    await db.query(
      `INSERT INTO security_events (user_id, device_id, event_type, ip_address, metadata)
       VALUES ($1, $2, $3, $4, $5::jsonb)`,
      [opts.userId ?? null, opts.deviceId ?? null, eventType, opts.ip ?? null, JSON.stringify(opts.metadata ?? {})]
    );
  } catch {
    // Do not crash request flow on non-critical audit log failure
  }
}