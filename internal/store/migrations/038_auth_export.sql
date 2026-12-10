ALTER TABLE auth_events ADD COLUMN exported INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_auth_events_export ON auth_events(exported, created_at);
