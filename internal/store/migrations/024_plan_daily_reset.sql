-- Daily traffic refresh option for plans. The plan traffic allowance is
-- restored once per day at the configured local time.
ALTER TABLE plans ADD COLUMN daily_reset INTEGER NOT NULL DEFAULT 0;
ALTER TABLE plans ADD COLUMN reset_minute INTEGER NOT NULL DEFAULT 0;
