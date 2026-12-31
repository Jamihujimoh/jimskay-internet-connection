import http from 'http';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { WebSocketServer } from 'ws';
import { config } from './config/env';
import { db } from './database/client';
import { runMigrations } from './database/migrate';
import authRoutes from './auth/routes';
import deviceRoutes from './devices/routes';
import connectionRoutes from './connections/routes';
import usageRoutes from './usage/routes';
import { attachSignalingHub } from './websocket/hub';
import { attachRelayServer } from './relay/server';

const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || config.allowedOrigins.length === 0 || config.allowedOrigins.includes(origin)) {
        callback(null, true);
      } else {
        callback(new Error('Origin not allowed by CORS'));
      }
    }
  })
);
app.use(express.json({ limit: '256kb' }));
app.use(
  '/api/',
  rateLimit({
    windowMs: 60_000,
    limit: 120,
    standardHeaders: 'draft-7',
    legacyHeaders: false
  })
);

app.get('/health', async (_req, res) => {
  let dbOk = false;
  try {
    await db.query('SELECT 1');
    dbOk = true;
  } catch {
    dbOk = false;
  }
  res.status(dbOk ? 200 : 503).json({
    status: dbOk ? 'ok' : 'degraded',
    service: 'jic-backend',
    version: '1.0.0',
    database: dbOk ? 'connected' : 'unavailable'
  });
});

app.use('/api/auth', authRoutes);
app.use('/api/devices', deviceRoutes);
app.use('/api/connections', connectionRoutes);
app.use('/api/usage', usageRoutes);

const server = http.createServer(app);
const signalingWss = new WebSocketServer({ noServer: true });
const relayWss = new WebSocketServer({ noServer: true, maxPayload: 128 * 1024 });

attachSignalingHub(signalingWss);
attachRelayServer(relayWss);

server.on('upgrade', (request, socket, head) => {
  const pathname = new URL(request.url || '/', 'http://localhost').pathname;
  if (pathname === '/ws') {
    signalingWss.handleUpgrade(request, socket, head, ws => {
      signalingWss.emit('connection', ws, request);
    });
  } else if (pathname === '/ws/relay') {
    relayWss.handleUpgrade(request, socket, head, ws => {
      relayWss.emit('connection', ws, request);
    });
  } else {
    socket.destroy();
  }
});

async function bootstrap() {
  if (config.databaseUrl) {
    await runMigrations();
  } else {
    console.warn('[JIC] DATABASE_URL not set; skipping automatic migrations.');
  }
  server.listen(config.port, () => {
    console.log(`[JIC] Backend & encrypted relay listening on port ${config.port}`);
  });
}

bootstrap().catch(err => {
  console.error('[JIC] Fatal startup error:', err);
  process.exit(1);
});