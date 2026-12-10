ALTER TABLE radius_sessions ADD COLUMN exported INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_radius_sessions_export ON radius_sessions(exported, active, updated_at);
