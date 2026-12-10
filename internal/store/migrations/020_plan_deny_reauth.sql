-- Deny a new authorization after the plan has ended. Used by the free hour
-- plan: the guest must contact reception, apply a coupon or use a voucher.
ALTER TABLE plans ADD COLUMN deny_reauth INTEGER NOT NULL DEFAULT 0;
UPDATE plans SET deny_reauth = 1 WHERE type = 'free';
