-- Per-admin section permissions. Empty value means "use the role defaults".
-- Format: JSON object {"users":"edit","plans":"view",...}.
ALTER TABLE admin_users ADD COLUMN permissions TEXT NOT NULL DEFAULT '';
