-- Records when an entitlement stopped being usable (time expired, traffic
-- exhausted or access revoked). A plan with a reuse interval starts its
-- cooldown from this moment.
ALTER TABLE entitlements ADD COLUMN ended_at INTEGER NOT NULL DEFAULT 0;
