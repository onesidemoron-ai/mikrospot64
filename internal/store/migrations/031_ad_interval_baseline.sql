-- Changing the ad interval used to clear the last-ad timestamp, which forced
-- an immediate ad on the next reconnect. Start the new interval from now for
-- entitlements that have no timestamp, so the guest is not interrupted until
-- the configured interval has actually passed.
UPDATE entitlements SET last_ad_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE last_ad_at = 0
  AND plan_id IN (SELECT id FROM plans WHERE ad_interval_minutes > 0);
