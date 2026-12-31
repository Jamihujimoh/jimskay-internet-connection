import { IncomingMessage } from 'http';
import WebSocket, { WebSocketServer } from 'ws';
import { db } from '../database/client';
import { verifyToken } from '../middleware/security';

const connectedDevices = new Map<string, WebSocket>();

export function broadcastToDevice(deviceId: string, type: string, payload: Record<string, unknown>): boolean {
  const ws = connectedDevices.get(deviceId);
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  ws.send(JSON.stringify({ type, payload, timestamp: Date.now() }));
  return true;
}

export function attachSignalingHub(wss: WebSocketServer): void {
  wss.on('connection', async (ws: WebSocket, req: IncomingMessage) => {
    const authHeader = req.headers.authorization;
    const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : '';
    const claims = verifyToken(token);
    const url = new URL(req.url || '/', 'http://localhost');
    const deviceId = url.searchParams.get('deviceId') || '';

    if (!claims || !deviceId) {
      ws.close(1008, 'Unauthorized signaling connection');
      return;
    }

    const own = await db.query(
      `SELECT id, device_code FROM devices WHERE id = $1 AND user_id = $2 AND is_revoked = FALSE`,
      [deviceId, claims.sub]
    );
    if (!own.rows[0]) {
      ws.close(1008, 'Device not authorized');
      return;
    }

    connectedDevices.set(deviceId, ws);
    await db.query(`UPDATE devices SET is_online = TRUE, last_seen_at = NOW() WHERE id = $1`, [deviceId]);
    ws.send(JSON.stringify({ type: 'device_online', payload: { deviceId, deviceCode: own.rows[0].device_code } }));

    ws.on('message', async raw => {
      try {
        const msg = JSON.parse(raw.toString()) as { type?: string; sessionId?: string; bytesRx?: number; bytesTx?: number };
        if (msg.type === 'heartbeat') {
          await db.query(`UPDATE devices SET last_seen_at = NOW() WHERE id = $1`, [deviceId]);
          ws.send(JSON.stringify({ type: 'heartbeat', payload: { serverTime: Date.now() } }));
        } else if (msg.type === 'traffic_update' && msg.sessionId) {
          const rx = Math.max(0, Number(msg.bytesRx || 0));
          const tx = Math.max(0, Number(msg.bytesTx || 0));
          await db.query(
            `UPDATE active_sessions SET bytes_received = GREATEST(bytes_received, $1), bytes_sent = GREATEST(bytes_sent, $2) WHERE id = $3`,
            [rx, tx, msg.sessionId]
          );
          await db.query(
            `INSERT INTO traffic_records (session_id, bytes_rx, bytes_tx) VALUES ($1, $2, $3)`,
            [msg.sessionId, rx, tx]
          );
        }
      } catch {
        // Ignore malformed control frames
      }
    });

    ws.on('close', async () => {
      if (connectedDevices.get(deviceId) === ws) {
        connectedDevices.delete(deviceId);
        await db.query(`UPDATE devices SET is_online = FALSE, last_seen_at = NOW() WHERE id = $1`, [deviceId]);
      }
    });
  });
}