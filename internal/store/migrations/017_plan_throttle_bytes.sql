-- Traffic allowance for the post-limit phase. The main quota runs at the
-- normal speed; after it is used up, this quota runs at the post-limit speed.
-- Zero means unlimited post-limit traffic (when a post-limit speed is set).
ALTER TABLE plans ADD COLUMN throttle_bytes INTEGER NOT NULL DEFAULT 0;
