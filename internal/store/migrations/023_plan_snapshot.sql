-- Snapshot of the plan limits that were applied to an entitlement. It lets the
-- system detect plan edits and recalculate the remaining time/traffic without
-- granting a fresh allowance.
ALTER TABLE entitlements ADD COLUMN plan_duration_sec INTEGER NOT NULL DEFAULT 0;
ALTER TABLE entitlements ADD COLUMN plan_traffic_bytes INTEGER NOT NULL DEFAULT 0;

UPDATE entitlements SET
    plan_duration_sec = CASE WHEN ends_at > starts_at THEN ends_at - starts_at ELSE 0 END,
    plan_traffic_bytes = traffic_quota;
