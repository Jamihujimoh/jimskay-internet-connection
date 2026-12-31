import { Router } from 'express';
import { z } from 'zod';
import { db, logSecurityEvent } from '../database/client';
import { hashPassword, signToken, verifyPassword } from '../middleware/security';

const router = Router();

const registerSchema = z.object({
  email: z.string().email().max(180),
  password: z.string().min(8).max(128),
  displayName: z.string().min(2).max(80)
});

const loginSchema = z.object({
  email: z.string().email().max(180),
  password: z.string().min(1).max(128)
});

const forgotSchema = z.object({
  email: z.string().email().max(180)
});

router.post('/register', async (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid registration details', details: parsed.error.flatten() });
    return;
  }
  const email = parsed.data.email.trim().toLowerCase();
  const displayName = parsed.data.displayName.trim();
  const passwordHash = hashPassword(parsed.data.password);

  try {
    const result = await db.query(
      `INSERT INTO users (email, password_hash, display_name)
       VALUES ($1, $2, $3)
       RETURNING id, email, display_name, created_at`,
      [email, passwordHash, displayName]
    );
    const user = result.rows[0];
    const token = signToken({ sub: user.id, email: user.email, displayName: user.display_name });
    await logSecurityEvent('auth_register', { userId: user.id, ip: req.ip });
    res.status(201).json({
      token,
      user: {
        id: user.id,
        email: user.email,
        displayName: user.display_name,
        createdAt: user.created_at
      }
    });
  } catch (err: unknown) {
    const pgErr = err as { code?: string };
    if (pgErr.code === '23505') {
      res.status(409).json({ error: 'An account with this email already exists' });
      return;
    }
    res.status(500).json({ error: 'Registration failed' });
  }
});

router.post('/login', async (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid credentials payload' });
    return;
  }
  const email = parsed.data.email.trim().toLowerCase();
  const result = await db.query(
    `SELECT id, email, password_hash, display_name, is_active, created_at
     FROM users WHERE email = $1`,
    [email]
  );
  const user = result.rows[0];
  if (!user || !user.is_active || !verifyPassword(parsed.data.password, user.password_hash)) {
    await logSecurityEvent('auth_login_failed', { ip: req.ip, metadata: { email } });
    res.status(401).json({ error: 'Invalid email or password' });
    return;
  }
  const token = signToken({ sub: user.id, email: user.email, displayName: user.display_name });
  const devResult = await db.query(
    `SELECT id, device_code, device_name, model, public_key, key_fingerprint, is_online, is_sharing, is_revoked, last_seen_at
     FROM devices WHERE user_id = $1 AND is_revoked = FALSE ORDER BY last_seen_at DESC LIMIT 1`,
    [user.id]
  );
  const dev = devResult.rows[0];
  await logSecurityEvent('auth_login_success', { userId: user.id, ip: req.ip });
  res.json({
    token,
    user: {
      id: user.id,
      email: user.email,
      displayName: user.display_name,
      createdAt: user.created_at
    },
    device: dev
      ? {
          id: dev.id,
          deviceCode: dev.device_code,
          deviceName: dev.device_name,
          model: dev.model,
          publicKey: dev.public_key,
          keyFingerprint: dev.key_fingerprint,
          isOnline: dev.is_online,
          isSharing: dev.is_sharing,
          isRevoked: dev.is_revoked,
          lastSeenAt: dev.last_seen_at
        }
      : null
  });
});

router.post('/forgot-password', async (req, res) => {
  const parsed = forgotSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Enter a valid email address' });
    return;
  }
  await logSecurityEvent('auth_password_reset_requested', {
    ip: req.ip,
    metadata: { email: parsed.data.email.trim().toLowerCase() }
  });
  res.json({
    ok: true,
    message: 'If this email is registered, configure SMTP in the backend to deliver reset links.'
  });
});

export default router;