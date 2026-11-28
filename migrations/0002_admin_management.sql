CREATE TABLE IF NOT EXISTS admin_deletion_codes (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL,
  admin_session_hash TEXT NOT NULL,
  target_user_id TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('anonymize','permanent')),
  code_salt TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  consumed_at TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_admin_deletion_codes_lookup
  ON admin_deletion_codes(admin_id, admin_session_hash, target_user_id, mode, created_at);
CREATE TABLE IF NOT EXISTS admin_audit_logs (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_id TEXT NOT NULL,
  details TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created ON admin_audit_logs(created_at);
