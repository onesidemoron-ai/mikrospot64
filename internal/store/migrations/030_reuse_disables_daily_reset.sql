-- Daily traffic reset and recurring plan reuse are alternative mechanisms.
-- A plan with a reuse interval is reissued as a whole, so the daily traffic
-- reset is redundant and must not run for it.
UPDATE plans SET daily_reset = 0, reset_minute = 0 WHERE reuse_interval_minutes > 0;
