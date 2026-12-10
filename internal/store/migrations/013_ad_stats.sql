-- Advertising impressions and clicks for dashboard statistics.
ALTER TABLE ads ADD COLUMN views INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ads ADD COLUMN clicks INTEGER NOT NULL DEFAULT 0;
