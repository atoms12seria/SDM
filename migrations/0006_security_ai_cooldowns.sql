-- Security AI analysis cooldown: prevent repeated AI calls for the same event pattern.
CREATE TABLE IF NOT EXISTS security_ai_cooldowns (
  fingerprint TEXT PRIMARY KEY,
  last_analyzed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_security_ai_cooldowns_time
  ON security_ai_cooldowns(last_analyzed_at);
