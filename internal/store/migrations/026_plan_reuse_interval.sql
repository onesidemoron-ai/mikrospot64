-- Recurring plan renewal: after this interval the user's latest entitlement
-- is reissued with a fresh duration and traffic allowance.
ALTER TABLE plans ADD COLUMN reuse_interval_minutes INTEGER NOT NULL DEFAULT 0;
