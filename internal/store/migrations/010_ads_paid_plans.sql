-- Paid plans toggle, forced ad interval and VIP exemption.
ALTER TABLE plans ADD COLUMN ad_interval_minutes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE entitlements ADD COLUMN last_ad_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN ad_exempt INTEGER NOT NULL DEFAULT 0;

UPDATE entitlements SET last_ad_at = starts_at WHERE last_ad_at = 0;

INSERT OR IGNORE INTO settings(key, value, updated_at)
VALUES('paid_plans_enabled', 'false', CAST(strftime('%s','now') AS INTEGER));
