-- Optional redirect after successful authorization. A plan value overrides the
-- global setting.
ALTER TABLE plans ADD COLUMN redirect_url TEXT NOT NULL DEFAULT '';
