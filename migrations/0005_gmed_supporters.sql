-- gmed.jp public short-link creator, supporter accounts, device binding and monitor records.
CREATE TABLE IF NOT EXISTS gmed_supporter_accounts (
  id TEXT PRIMARY KEY,
  login_id TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  ad_level INTEGER NOT NULL DEFAULT 1 CHECK(ad_level IN (1,2,3)),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
  device_hash TEXT,
  device_registered_at TEXT,
  last_login_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS gmed_supporter_sessions (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES gmed_supporter_accounts(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_gmed_supporter_sessions_expiry ON gmed_supporter_sessions(expires_at);
CREATE TABLE IF NOT EXISTS gmed_rate_limits (
  ip_hash TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  request_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS gmed_monitor_tokens (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT REFERENCES gmed_supporter_accounts(id) ON DELETE SET NULL,
  device_hash TEXT,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_gmed_monitor_tokens_expiry ON gmed_monitor_tokens(expires_at);
CREATE TABLE IF NOT EXISTS gmed_monitor_events (
  id TEXT PRIMARY KEY,
  account_id TEXT REFERENCES gmed_supporter_accounts(id) ON DELETE SET NULL,
  device_hash TEXT,
  event_type TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_gmed_monitor_events_created ON gmed_monitor_events(created_at);
