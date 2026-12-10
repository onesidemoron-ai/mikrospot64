-- Remove tables and columns that are no longer used by the application.
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS jobs;
DROP TABLE IF EXISTS netflow_rollups;
DROP TABLE IF EXISTS payments;
DROP TABLE IF EXISTS refunds;

ALTER TABLE plans DROP COLUMN daily_bytes;
ALTER TABLE plans DROP COLUMN daily_reset;
ALTER TABLE plans DROP COLUMN reset_minute;
ALTER TABLE plans DROP COLUMN queue_parent;

ALTER TABLE entitlements DROP COLUMN daily_bytes;
