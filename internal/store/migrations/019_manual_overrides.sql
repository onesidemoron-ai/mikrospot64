-- Explicitly tracked manual overrides. Unlike comparing live values with the
-- plan, these survive throttling and other internal speed changes.
ALTER TABLE entitlements ADD COLUMN manual_speed_down INTEGER NOT NULL DEFAULT 0;
ALTER TABLE entitlements ADD COLUMN manual_speed_up INTEGER NOT NULL DEFAULT 0;
ALTER TABLE entitlements ADD COLUMN manual_traffic INTEGER NOT NULL DEFAULT 0;
