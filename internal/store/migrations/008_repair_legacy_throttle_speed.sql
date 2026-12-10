-- Versions prior to 2.11.0 wrote the post-limit speed into the normal speed
-- columns when they believed the traffic allowance was exhausted. Repair those
-- rows: if traffic remains and the stored speed equals the plan's throttle
-- speed, restore the plan's pre-limit speed.
UPDATE entitlements
SET speed_down_kbps = (SELECT p.speed_down_kbps FROM plans p WHERE p.id = entitlements.plan_id),
    speed_up_kbps = (SELECT p.speed_up_kbps FROM plans p WHERE p.id = entitlements.plan_id),
    throttled = 0
WHERE active = 1
  AND traffic_left > 0
  AND EXISTS (
    SELECT 1 FROM plans p
    WHERE p.id = entitlements.plan_id
      AND (p.throttle_down_kbps > 0 OR p.throttle_up_kbps > 0)
      AND entitlements.speed_down_kbps = p.throttle_down_kbps
      AND entitlements.speed_up_kbps = p.throttle_up_kbps
  );
