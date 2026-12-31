import { Router } from 'express';
import { db } from '../database/client';
import { AuthedRequest, requireAuth } from '../middleware/security';

const router = Router();
router.use(requireAuth);

router.get('/', async (req: AuthedRequest, res) => {
  const userId = req.user!.sub;
  const summaryRes = await db.query(
    `SELECT COALESCE(SUM(h.bytes_received), 0) AS total_rx,
            COALESCE(SUM(h.bytes_sent), 0) AS total_tx,
            COUNT(*)::int AS session_count
     FROM connection_history h
     LEFT JOIN devices p ON p.id = h.provider_device_id
     LEFT JOIN devices r ON r.id = h.receiver_device_id
     WHERE p.user_id = $1 OR r.user_id = $1`,
    [userId]
  );
  const devRes = await db.query(
    `SELECT id, device_code, device_name, model, key_fingerprint, is_online, is_sharing, is_revoked, last_seen_at
     FROM devices WHERE user_id = $1 ORDER BY last_seen_at DESC`,
    [userId]
  );
  const row = summaryRes.rows[0];
  res.json({
    summary: {
      totalBytesRx: Number(row?.total_rx || 0),
      totalBytesTx: Number(row?.total_tx || 0),
      sessionCount: Number(row?.session_count || 0),
      periodDays: 30
    },
    devices: devRes.rows.map(d => ({
      id: d.id,
      deviceCode: d.device_code,
      deviceName: d.device_name,
      model: d.model,
      keyFingerprint: d.key_fingerprint,
      isOnline: d.is_online,
      isSharing: d.is_sharing,
      isRevoked: d.is_revoked,
      lastSeenAt: d.last_seen_at
    }))
  });
});

export default router;