-- Force the first ad for active subscriptions on plans with a configured
-- interval. This repairs entitlements created before ads were enabled.
UPDATE entitlements
SET last_ad_at = 0
WHERE active = 1
  AND plan_id IN (SELECT id FROM plans WHERE ad_interval_minutes > 0);
