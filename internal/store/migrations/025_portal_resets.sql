-- Per-user portal authorization reset marker. Identity cookies issued before
-- this timestamp are rejected, forcing the guest to authorize again.
CREATE TABLE IF NOT EXISTS portal_resets (
    user_id TEXT PRIMARY KEY,
    reset_at INTEGER NOT NULL
);
