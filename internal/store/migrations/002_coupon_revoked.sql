ALTER TABLE coupons ADD COLUMN revoked_at INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_coupons_revoked ON coupons(revoked_at);
