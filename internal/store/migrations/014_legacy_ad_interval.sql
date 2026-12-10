-- The legacy "ad_required" checkbox now means a daily forced ad when no
-- explicit interval is configured.
UPDATE plans SET ad_interval_minutes = 1440
WHERE ad_required = 1 AND ad_interval_minutes = 0;

UPDATE entitlements SET last_ad_at = 0
WHERE active = 1
  AND plan_id IN (SELECT id FROM plans WHERE ad_interval_minutes > 0);
