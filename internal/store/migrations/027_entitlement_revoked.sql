-- Marks entitlements revoked by an administrator. Recurring plan renewal must
-- not reactivate revoked access.
ALTER TABLE entitlements ADD COLUMN revoked_at INTEGER NOT NULL DEFAULT 0;
