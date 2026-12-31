import { Router } from 'express';
import { z } from 'zod';
import { db, logSecurityEvent } from '../database/client';
import { AuthedRequest, generateDeviceCode, requireAuth } from '../middleware/security';
import { broadcastToDevice } from '../websocket/hub';

const router = Router();
router.use(requireAuth);

const registerDeviceSchema = z.object({
  deviceName: z.string().min(1).max(120),
  model: z.string().max(120).optional().default(''),
  publicKey: z.string().min(16).max(2048),
  keyFingerprint: z.string().min(4).max(128),
  osVersion: z.string().max(120).optional().default('')
});

const sharingSchema = z.object({
  isSharing: z.boolean(),
  stunEndpoint: z.string().max(120).nullable().optional()
});

function formatDevice(row: Record<string, unknown>) {
  return {
    id: row.id,
    deviceCode: row.device_code,
    deviceName: row.device_name,
    model: row.model ?? '',
    publicKey: row.public_key ?? '',
    keyFingerprint: row.key_fingerprint ?? '',
    isOnline: Boolean(row.is_online),
    isSharing: Boolean(row.is_sharing),
    isRevoked: Boolean(row.is_revoked),
    lastSeenAt: row.last_seen_at ?? ''
  };
}

router.post('/register', async (req: AuthedRequest, res) => {
  const parsed = registerDeviceSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid device payload', details: parsed.error.flatten() });
    return;
  }
  const userId = req.user!.sub;
  const existing = await db.query(
    `SELECT * FROM devices WHERE user_id = $1 AND key_fingerprint = $2 AND is_revoked = FALSE LIMIT 1`,
    [userId, parsed.data.keyFingerprint]
  );

  if (existing.rows[0]) {
    const updated = await db.query(
      `UPDATE devices
       SET device_name = $1, model = $2, os_version = $3, public_key = $4, is_online = TRUE, last_seen_at = NOW()
       WHERE id = $5 RETURNING *`,
      [parsed.data.deviceName, parsed.data.model, parsed.data.osVersion, parsed.data.publicKey, existing.rows[0].id]
    );
    res.json(formatDevice(updated.rows[0]));
    return;
  }

  let deviceCode = generateDeviceCode();
  for (let i = 0; i < 5; i++) {
    const clash = await db.query(`SELECT 1 FROM devices WHERE device_code = $1`, [deviceCode]);
    if (!clash.rowCount) break;
    deviceCode = generateDeviceCode();
  }

  const inserted = await db.query(
    `INSERT INTO devices (user_id, device_code, device_name, model, os_version, public_key, key_fingerprint, is_online)
     VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE)
     RETURNING *`,
    [userId, deviceCode, parsed.data.deviceName, parsed.data.model, parsed.data.osVersion, parsed.data.publicKey, parsed.data.keyFingerprint]
  );
  const device = inserted.rows[0];
  await db.query(
    `INSERT INTO device_credentials (device_id, public_key, fingerprint) VALUES ($1, $2, $3)`,
    [device.id, parsed.data.publicKey, parsed.data.keyFingerprint]
  );
  await logSecurityEvent('device_registered', { userId, deviceId: device.id, ip: req.ip });
  res.status(201).json(formatDevice(device));
});

router.get('/me', async (req: AuthedRequest, res) => {
  const result = await db.query(
    `SELECT * FROM devices WHERE user_id = $1 AND is_revoked = FALSE ORDER BY last_seen_at DESC LIMIT 1`,
    [req.user!.sub]
  );
  if (!result.rows[0]) {
    res.status(404).json({ error: 'No registered device found' });
    return;
  }
  res.json(formatDevice(result.rows[0]));
});

router.post('/me/sharing', async (req: AuthedRequest, res) => {
  const parsed = sharingSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid sharing update' });
    return;
  }
  const result = await db.query(
    `UPDATE devices
     SET is_sharing = $1, stun_endpoint = COALESCE($2, stun_endpoint), is_online = TRUE, last_seen_at = NOW()
     WHERE user_id = $3 AND is_revoked = FALSE
     RETURNING *`,
    [parsed.data.isSharing, parsed.data.stunEndpoint ?? null, req.user!.sub]
  );
  if (!result.rows[0]) {
    res.status(404).json({ error: 'Register a device before enabling sharing' });
    return;
  }
  res.json(formatDevice(result.rows[0]));
});

router.get('/:id/status', async (req: AuthedRequest, res) => {
  const idParam = String(req.params.id).trim().toUpperCase();
  const result = await db.query(
    `SELECT * FROM devices WHERE (UPPER(device_code) = $1 OR id::text = $1) AND is_revoked = FALSE LIMIT 1`,
    [idParam]
  );
  const dev = result.rows[0];
  if (!dev) {
    res.status(404).json({ error: 'Provider device not found' });
    return;
  }
  const available = Boolean(dev.is_online && dev.is_sharing && !dev.is_revoked);
  res.json({
    device: {
      id: dev.id,
      deviceCode: dev.device_code,
      deviceName: dev.device_name,
      model: dev.model,
      keyFingerprint: dev.key_fingerprint,
      isOnline: dev.is_online,
      isSharing: dev.is_sharing,
      isRevoked: dev.is_revoked,
      lastSeenAt: dev.last_seen_at
    },
    available,
    message: available ? 'Provider is online and accepting requests' : 'Provider is currently offline or not sharing'
  });
});

router.post('/:id/revoke', async (req: AuthedRequest, res) => {
  const deviceId = String(req.params.id);
  const result = await db.query(
    `UPDATE devices SET is_revoked = TRUE, is_sharing = FALSE, is_online = FALSE
     WHERE id = $1 AND user_id = $2 RETURNING id`,
    [deviceId, req.user!.sub]
  );
  if (!result.rowCount) {
    res.status(404).json({ error: 'Device not found or access denied' });
    return;
  }
  await db.query(
    `UPDATE device_credentials SET revoked_at = NOW() WHERE device_id = $1 AND revoked_at IS NULL`,
    [deviceId]
  );
  broadcastToDevice(deviceId, 'tunnel_disconnected', { reason: 'Device revoked by owner' });
  await logSecurityEvent('device_revoked', { userId: req.user!.sub, deviceId, ip: req.ip });
  res.json({ ok: true, message: 'Device access revoked' });
});

export default router;