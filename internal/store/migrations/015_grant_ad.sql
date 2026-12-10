-- Per-grant ad confirmation. A new authorization creates a new grant and
-- therefore shows ads again; the interval only controls the forced session
-- break that sends the client back to the portal.
ALTER TABLE grants ADD COLUMN ad_confirmed INTEGER NOT NULL DEFAULT 0;
