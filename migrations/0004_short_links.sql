-- 管理者専用URL短縮機能
CREATE TABLE IF NOT EXISTS short_links (
  short_id TEXT PRIMARY KEY CHECK(length(short_id) = 6),
  target_url TEXT NOT NULL,
  created_by TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_short_links_created_at ON short_links(created_at);
