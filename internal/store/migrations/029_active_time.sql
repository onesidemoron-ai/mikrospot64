-- Plans can count only the time the guest is actually online. For short plans
-- (under six hours) this is enabled by default, because a wall-clock timer
-- would otherwise expire while the guest is away from the network.
ALTER TABLE plans ADD COLUMN count_active_time INTEGER NOT NULL DEFAULT 0;
UPDATE plans SET count_active_time = 1
WHERE duration_sec > 0 AND duration_sec < 21600;

-- Baseline for the active-time timer. While the guest is offline the plan
-- timer is frozen; on the next portal or RADIUS access the offline gap is
-- added back to starts_at and ends_at.
ALTER TABLE entitlements ADD COLUMN last_active_at INTEGER NOT NULL DEFAULT 0;
UPDATE entitlements SET last_active_at = CAST(strftime('%s', 'now') AS INTEGER);
