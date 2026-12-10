CREATE TABLE IF NOT EXISTS nas (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  nas_cidr TEXT NOT NULL DEFAULT '',
  client_cidr TEXT NOT NULL DEFAULT '',
  gateway_ip TEXT NOT NULL DEFAULT '',
  login_url TEXT NOT NULL DEFAULT '',
  secret_enc TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nas_enabled ON nas(enabled);
CREATE INDEX IF NOT EXISTS idx_nas_nas_cidr ON nas(nas_cidr);
CREATE INDEX IF NOT EXISTS idx_nas_client_cidr ON nas(client_cidr);
