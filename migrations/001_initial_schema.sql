CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_code TEXT NOT NULL UNIQUE,
  device_name TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  public_key TEXT NOT NULL,
  key_fingerprint TEXT NOT NULL,
  is_online BOOLEAN NOT NULL DEFAULT FALSE,
  is_sharing BOOLEAN NOT NULL DEFAULT FALSE,
  is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
  stun_endpoint TEXT,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);
CREATE INDEX IF NOT EXISTS idx_devices_code ON devices(device_code);

CREATE TABLE IF NOT EXISTS device_credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  key_version INT NOT NULL DEFAULT 1,
  public_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_permissions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  receiver_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  is_trusted BOOLEAN NOT NULL DEFAULT FALSE,
  is_blocked BOOLEAN NOT NULL DEFAULT FALSE,
  max_bytes_limit BIGINT NOT NULL DEFAULT 0,
  max_duration_seconds INT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(provider_device_id, receiver_device_id)
);

CREATE TABLE IF NOT EXISTS connection_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  receiver_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  receiver_public_key TEXT NOT NULL,
  nonce TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','expired','cancelled')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  decided_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_conn_req_provider ON connection_requests(provider_device_id, status);

CREATE TABLE IF NOT EXISTS active_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id UUID REFERENCES connection_requests(id) ON DELETE SET NULL,
  provider_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  receiver_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  transport_mode TEXT NOT NULL DEFAULT 'relay' CHECK (transport_mode IN ('direct','relay')),
  status TEXT NOT NULL DEFAULT 'connecting' CHECK (status IN ('connecting','connected','relay_active','reconnecting','disconnected','expired')),
  max_bytes_limit BIGINT NOT NULL DEFAULT 0,
  max_duration_seconds INT NOT NULL DEFAULT 0,
  bytes_received BIGINT NOT NULL DEFAULT 0,
  bytes_sent BIGINT NOT NULL DEFAULT 0,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ended_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS tunnel_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID NOT NULL REFERENCES active_sessions(id) ON DELETE CASCADE,
  relay_token_hash TEXT NOT NULL,
  local_tunnel_ip TEXT NOT NULL DEFAULT '10.88.0.2',
  gateway_tunnel_ip TEXT NOT NULL DEFAULT '10.88.0.1',
  mtu INT NOT NULL DEFAULT 1280,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS traffic_records (
  id BIGSERIAL PRIMARY KEY,
  session_id UUID NOT NULL REFERENCES active_sessions(id) ON DELETE CASCADE,
  bytes_rx BIGINT NOT NULL DEFAULT 0,
  bytes_tx BIGINT NOT NULL DEFAULT 0,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_traffic_session ON traffic_records(session_id, recorded_at);

CREATE TABLE IF NOT EXISTS connection_history (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID,
  provider_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  receiver_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  transport_mode TEXT NOT NULL DEFAULT 'relay',
  bytes_received BIGINT NOT NULL DEFAULT 0,
  bytes_sent BIGINT NOT NULL DEFAULT 0,
  duration_seconds INT NOT NULL DEFAULT 0,
  final_status TEXT NOT NULL,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ended_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_events (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  ip_address TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type, created_at);