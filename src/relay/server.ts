import { IncomingMessage } from 'http';
import WebSocket, { WebSocketServer } from 'ws';
import { db } from '../database/client';
import { hashRelayToken } from '../middleware/security';
import { broadcastToDevice } from '../websocket/hub';

interface RelayPair {
  provider?: WebSocket;
  receiver?: WebSocket;
  providerDeviceId: string;
  receiverDeviceId: string;
}

const activeRelays = new Map<string, RelayPair>();

export function attachRelayServer(wss: WebSocketServer): void {
  wss.on('connection', async (ws: WebSocket, req: IncomingMessage) => {
    const url = new URL(req.url || '/', 'http://localhost');
    const sessionId = url.searchParams.get('sessionId') || '';
    const role = url.searchParams.get('role') || '';
    const token = url.searchParams.get('token') || '';

    if (!sessionId || !token || (role !== 'provider' && role !== 'receiver')) {
      ws.close(1008, 'Missing relay credentials');
      return;
    }

    const q = await db.query(
      `SELECT t.relay_token_hash, t.expires_at, s.provider_device_id, s.receiver_device_id, s.ended_at
       FROM tunnel_sessions t
       JOIN active_sessions s ON s.id = t.session_id
       WHERE t.session_id = $1 ORDER BY t.created_at DESC LIMIT 1`,
      [sessionId]
    );
    const row = q.rows[0];
    if (!row || row.ended_at || new Date(row.expires_at).getTime() < Date.now()) {
      ws.close(1008, 'Relay session expired or closed');
      return;
    }
    if (hashRelayToken(token) !== row.relay_token_hash) {
      ws.close(1008, 'Invalid relay token');
      return;
    }

    let pair = activeRelays.get(sessionId);
    if (!pair) {
      pair = {
        providerDeviceId: row.provider_device_id,
        receiverDeviceId: row.receiver_device_id
      };
      activeRelays.set(sessionId, pair);
    }

    if (role === 'provider') {
      pair.provider = ws;
    } else {
      pair.receiver = ws;
    }

    if (pair.provider?.readyState === WebSocket.OPEN && pair.receiver?.readyState === WebSocket.OPEN) {
      await db.query(`UPDATE active_sessions SET status = 'relay_active' WHERE id = $1`, [sessionId]);
      broadcastToDevice(pair.providerDeviceId, 'tunnel_connected', { sessionId, mode: 'relay' });
      broadcastToDevice(pair.receiverDeviceId, 'tunnel_connected', { sessionId, mode: 'relay' });
    }

    ws.on('message', (data, isBinary) => {
      if (!isBinary) return;
      const peer = role === 'provider' ? pair?.receiver : pair?.provider;
      if (peer && peer.readyState === WebSocket.OPEN) {
        peer.send(data, { binary: true });
      }
    });

    ws.on('close', () => {
      const current = activeRelays.get(sessionId);
      if (!current) return;
      if (role === 'provider' && current.provider === ws) current.provider = undefined;
      if (role === 'receiver' && current.receiver === ws) current.receiver = undefined;
      const other = role === 'provider' ? current.receiver : current.provider;
      if (other && other.readyState === WebSocket.OPEN) {
        other.close(1000, 'Peer left relay');
      }
      if (!current.provider && !current.receiver) {
        activeRelays.delete(sessionId);
      }
    });
  });
}