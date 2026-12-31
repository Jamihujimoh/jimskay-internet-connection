import crypto from 'crypto';
import { Router } from 'express';
import { z } from 'zod';
import { config } from '../config/env';
import { db, logSecurityEvent } from '../database/client';
import {
  AuthedRequest,
  generateTurnCredentials,
  hashRelayToken,
  requireAuth
} from '../middleware/security';
import { broadcastToDevice } from '../websocket/hub';

const router = Router();
router.use(requireAuth);

const requestSchema = z.object({
  providerDeviceCode: z.string().min(6).max(32),
  receiverDeviceId: z.string().uuid(),
  receiverPublicKey: z.string().min(16).max(2048),
  nonce: z.string().min(16).max(128)
});

const approveSchema = z.object({
  maxBytesLimit: z.number().int().min(0).optional().default(0),
  maxDurationSeconds: z.number().int().min(0).optional().default(0)
});

router.post('/request', async (req: AuthedRequest, res) => {
  const parsed = requestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid connection request payload' });
    return;
  }
  const { providerDeviceCode, receiverDeviceId, receiverPublicKey, nonce } = parsed.data;

  const recvRes = await db.query(
    `SELECT * FROM devices WHERE id = $1 AND user_id = $2 AND is_revoked = FALSE`,
    [receiverDeviceId, req.user!.sub]
  );
  const receiver = recvRes.rows[0];
  if (!receiver) {
    res.status(403).json({ error: 'Receiver device not owned by caller' });
    return;
  }

  const provRes = await db.query(
    `SELECT * FROM devices WHERE UPPER(device_code) = $1 AND is_revoked = FALSE LIMIT 1`,
    [providerDeviceCode.trim().toUpperCase()]
  );
  const provider = provRes.rows[0];
  if (!provider || !provider.is_sharing) {
    res.status(404).json({ error: 'Provider unavailable or not currently sharing' });
    return;
  }

  const permRes = await db.query(
    `SELECT * FROM device_permissions WHERE provider_device_id = $1 AND receiver_device_id = $2`,
    [provider.id, receiver.id]
  );
  if (permRes.rows[0]?.is_blocked) {
    res.status(403).json({ error: 'This device is blocked by the provider' });
    return;
  }

  try {
    const expiresAt = new Date(Date.now() + 2 * 60_000);
    const reqInsert = await db.query(
      `INSERT INTO connection_requests (provider_device_id, receiver_device_id, receiver_public_key, nonce, expires_at)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [provider.id, receiver.id, receiverPublicKey, nonce, expiresAt.toISOString()]
    );
    const cr = reqInsert.rows[0];
    broadcastToDevice(provider.id, 'connection_request', {
      id: cr.id,
      providerDeviceId: provider.id,
      receiverDeviceId: receiver.id,
      receiverDeviceCode: receiver.device_code,
      receiverDeviceName: receiver.device_name,
      receiverPublicKey,
      createdAt: cr.created_at
    });
    await logSecurityEvent('connection_requested', {
      userId: req.user!.sub,
      deviceId: receiver.id,
      ip: req.ip,
      metadata: { requestId: cr.id, providerCode: provider.device_code }
    });
    res.status(201).json({
      status: 'pending',
      request: {
        id: cr.id,
        providerDeviceId: provider.id,
        providerDeviceCode: provider.device_code,
        receiverDeviceId: receiver.id,
        receiverDeviceCode: receiver.device_code,
        receiverDeviceName: receiver.device_name,
        status: cr.status,
        createdAt: cr.created_at,
        expiresAt: cr.expires_at
      },
      message: 'Connection request sent to provider'
    });
  } catch (err: unknown) {
    const pgErr = err as { code?: string };
    if (pgErr.code === '23505') {
      res.status(409).json({ error: 'Replay detected: nonce already used' });
      return;
    }
    res.status(500).json({ error: 'Could not create connection request' });
  }
});

router.post('/:id/approve', async (req: AuthedRequest, res) => {
  const parsed = approveSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid approval limits' });
    return;
  }
  const requestId = String(req.params.id);
  const q = await db.query(
    `SELECT cr.*, p.user_id AS provider_user_id, p.device_code AS provider_code, p.device_name AS provider_name,
            p.public_key AS provider_pub, r.device_code AS receiver_code, r.device_name AS receiver_name
     FROM connection_requests cr
     JOIN devices p ON p.id = cr.provider_device_id
     JOIN devices r ON r.id = cr.receiver_device_id
     WHERE cr.id = $1`,
    [requestId]
  );
  const row = q.rows[0];
  if (!row || row.provider_user_id !== req.user!.sub) {
    res.status(403).json({ error: 'Request not found or caller is not provider owner' });
    return;
  }
  if (row.status !== 'pending' || new Date(row.expires_at).getTime() < Date.now()) {
    res.status(409).json({ error: 'Request is no longer pending or has expired' });
    return;
  }

  await db.query(
    `UPDATE connection_requests SET status = 'approved', decided_at = NOW() WHERE id = $1`,
    [requestId]
  );

  const sessionRes = await db.query(
    `INSERT INTO active_sessions (request_id, provider_device_id, receiver_device_id, transport_mode, status, max_bytes_limit, max_duration_seconds)
     VALUES ($1, $2, $3, 'relay', 'connecting', $4, $5)
     RETURNING *`,
    [requestId, row.provider_device_id, row.receiver_device_id, parsed.data.maxBytesLimit, parsed.data.maxDurationSeconds]
  );
  const session = sessionRes.rows[0];
  const relayToken = crypto.randomBytes(24).toString('base64url');
  const expiresAt = new Date(Date.now() + config.relaySessionTtlSeconds * 1000);

  await db.query(
    `INSERT INTO tunnel_sessions (session_id, relay_token_hash, expires_at)
     VALUES ($1, $2, $3)`,
    [session.id, hashRelayToken(relayToken), expiresAt.toISOString()]
  );

  const tunnelPayload = {
    sessionId: session.id,
    relayUrl: config.publicRelayWsUrl,
    relayToken,
    peerPublicKey: row.provider_pub,
    localTunnelIp: '10.88.0.2',
    gatewayTunnelIp: '10.88.0.1',
    dnsServers: ['1.1.1.1', '8.8.8.8'],
    mtu: 1280,
    expiresAt: expiresAt.toISOString(),
    mode: 'relay',
    providerDeviceName: row.provider_name,
    providerDeviceCode: row.provider_code,
    turn: generateTurnCredentials(row.receiver_device_id)
  };

  broadcastToDevice(row.receiver_device_id, 'connection_approved', tunnelPayload);
  broadcastToDevice(row.receiver_device_id, 'tunnel_ready', tunnelPayload);
  await logSecurityEvent('connection_approved', {
    userId: req.user!.sub,
    deviceId: row.provider_device_id,
    ip: req.ip,
    metadata: { sessionId: session.id }
  });

  res.json({
    status: 'approved',
    session: {
      id: session.id,
      providerDeviceId: row.provider_device_id,
      providerDeviceCode: row.provider_code,
      providerDeviceName: row.provider_name,
      receiverDeviceId: row.receiver_device_id,
      receiverDeviceCode: row.receiver_code,
      receiverDeviceName: row.receiver_name,
      status: session.status,
      transportMode: session.transport_mode
    },
    tunnel: tunnelPayload
  });
});

router.post('/:id/reject', async (req: AuthedRequest, res) => {
  const requestId = String(req.params.id);
  const q = await db.query(
    `SELECT cr.*, p.user_id AS provider_user_id
     FROM connection_requests cr JOIN devices p ON p.id = cr.provider_device_id
     WHERE cr.id = $1`,
    [requestId]
  );
  const row = q.rows[0];
  if (!row || row.provider_user_id !== req.user!.sub) {
    res.status(403).json({ error: 'Access denied' });
    return;
  }
  await db.query(`UPDATE connection_requests SET status = 'rejected', decided_at = NOW() WHERE id = $1`, [requestId]);
  broadcastToDevice(row.receiver_device_id, 'connection_rejected', {
    requestId,
    reason: 'Provider declined the connection request'
  });
  res.json({ ok: true, status: 'rejected', message: 'Request rejected' });
});

router.post('/:id/disconnect', async (req: AuthedRequest, res) => {
  const sessionId = String(req.params.id);
  const q = await db.query(
    `SELECT s.*, p.user_id AS p_uid, r.user_id AS r_uid
     FROM active_sessions s
     JOIN devices p ON p.id = s.provider_device_id
     JOIN devices r ON r.id = s.receiver_device_id
     WHERE s.id = $1`,
    [sessionId]
  );
  const s = q.rows[0];
  if (!s || (s.p_uid !== req.user!.sub && s.r_uid !== req.user!.sub)) {
    res.status(403).json({ error: 'Session not found or access denied' });
    return;
  }
  await db.query(`UPDATE active_sessions SET status = 'disconnected', ended_at = NOW() WHERE id = $1`, [sessionId]);
  await db.query(
    `INSERT INTO connection_history (session_id, provider_device_id, receiver_device_id, transport_mode, bytes_received, bytes_sent, duration_seconds, final_status, started_at, ended_at)
     VALUES ($1, $2, $3, $4, $5, $6, GREATEST(0, EXTRACT(EPOCH FROM (NOW() - $7))::int), 'disconnected', $7, NOW())`,
    [s.id, s.provider_device_id, s.receiver_device_id, s.transport_mode, s.bytes_received, s.bytes_sent, s.started_at]
  );
  broadcastToDevice(s.provider_device_id, 'tunnel_disconnected', { sessionId, reason: 'Peer disconnected' });
  broadcastToDevice(s.receiver_device_id, 'tunnel_disconnected', { sessionId, reason: 'Peer disconnected' });
  res.json({ ok: true, message: 'Session disconnected' });
});

router.get('/active', async (req: AuthedRequest, res) => {
  const userId = req.user!.sub;
  const sessions = await db.query(
    `SELECT s.*, p.device_code AS p_code, p.device_name AS p_name, p.user_id AS p_uid,
            r.device_code AS r_code, r.device_name AS r_name
     FROM active_sessions s
     JOIN devices p ON p.id = s.provider_device_id
     JOIN devices r ON r.id = s.receiver_device_id
     WHERE (p.user_id = $1 OR r.user_id = $1) AND s.ended_at IS NULL
     ORDER BY s.started_at DESC`,
    [userId]
  );
  const requests = await db.query(
    `SELECT cr.*, p.device_code AS p_code, r.device_code AS r_code, r.device_name AS r_name
     FROM connection_requests cr
     JOIN devices p ON p.id = cr.provider_device_id
     JOIN devices r ON r.id = cr.receiver_device_id
     WHERE p.user_id = $1 AND cr.status = 'pending' AND cr.expires_at > NOW()
     ORDER BY cr.created_at DESC`,
    [userId]
  );
  res.json({
    sessions: sessions.rows.map(s => ({
      id: s.id,
      role: s.p_uid === userId ? 'provider' : 'receiver',
      providerDeviceId: s.provider_device_id,
      providerDeviceCode: s.p_code,
      providerDeviceName: s.p_name,
      receiverDeviceId: s.receiver_device_id,
      receiverDeviceCode: s.r_code,
      receiverDeviceName: s.r_name,
      status: s.status,
      transportMode: s.transport_mode,
      bytesReceived: Number(s.bytes_received),
      bytesSent: Number(s.bytes_sent),
      startedAt: new Date(s.started_at).getTime(),
      maxBytesLimit: Number(s.max_bytes_limit),
      maxDurationSeconds: Number(s.max_duration_seconds)
    })),
    pendingRequests: requests.rows.map(r => ({
      id: r.id,
      providerDeviceId: r.provider_device_id,
      providerDeviceCode: r.p_code,
      receiverDeviceId: r.receiver_device_id,
      receiverDeviceCode: r.r_code,
      receiverDeviceName: r.r_name,
      receiverPublicKey: r.receiver_public_key,
      status: r.status,
      createdAt: r.created_at,
      expiresAt: r.expires_at
    }))
  });
});

router.get('/history', async (req: AuthedRequest, res) => {
  const userId = req.user!.sub;
  const rows = await db.query(
    `SELECT h.*, p.device_code AS p_code, p.device_name AS p_name, p.user_id AS p_uid,
            r.device_code AS r_code, r.device_name AS r_name
     FROM connection_history h
     LEFT JOIN devices p ON p.id = h.provider_device_id
     LEFT JOIN devices r ON r.id = h.receiver_device_id
     WHERE p.user_id = $1 OR r.user_id = $1
     ORDER BY h.started_at DESC LIMIT 100`,
    [userId]
  );
  res.json({
    history: rows.rows.map(h => ({
      id: h.id,
      role: h.p_uid === userId ? 'provider' : 'receiver',
      providerDeviceId: h.provider_device_id ?? '',
      providerDeviceCode: h.p_code ?? '',
      providerDeviceName: h.p_name ?? 'Provider',
      receiverDeviceId: h.receiver_device_id ?? '',
      receiverDeviceCode: h.r_code ?? '',
      receiverDeviceName: h.r_name ?? 'Receiver',
      status: h.final_status,
      transportMode: h.transport_mode,
      bytesReceived: Number(h.bytes_received),
      bytesSent: Number(h.bytes_sent),
      startedAt: new Date(h.started_at).getTime()
    }))
  });
});

export default router;