-- Separate the traffic allowance from the remaining balance so that
-- traffic_left = 0 can no longer mean both "unlimited" and "exhausted".
ALTER TABLE entitlements ADD COLUMN traffic_quota INTEGER NOT NULL DEFAULT 0;
ALTER TABLE entitlements ADD COLUMN throttled INTEGER NOT NULL DEFAULT 0;

UPDATE entitlements
SET traffic_quota = COALESCE((SELECT p.traffic_bytes FROM plans p WHERE p.id = entitlements.plan_id), 0);

-- Existing rows with traffic_left = 0 were created as unlimited. Give them
-- their plan allowance instead of treating them as already exhausted.
UPDATE entitlements
SET traffic_left = traffic_quota
WHERE traffic_quota > 0 AND traffic_left = 0;
