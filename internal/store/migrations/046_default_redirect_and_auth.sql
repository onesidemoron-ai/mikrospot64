-- Default post-authorization destination and default auth methods.
-- SMS is not part of the stock setup: call, voucher and manual approval.
INSERT OR IGNORE INTO settings(key, value, updated_at)
VALUES('redirect_url', 'https://MikroSpot.ru', CAST(strftime('%s', 'now') AS INTEGER));

UPDATE settings
SET value = 'https://MikroSpot.ru', updated_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE key = 'redirect_url' AND TRIM(value) = '';

UPDATE plans
SET redirect_url = 'https://MikroSpot.ru'
WHERE code IN ('free', 'voucher', 'voucher-3d', 'voucher-7d', 'voucher-11d', 'voucher-14d', 'voucher-30d')
  AND TRIM(COALESCE(redirect_url, '')) = '';

UPDATE settings
SET value = 'none'
WHERE key = 'auth_fallback'
  AND value = 'sms'
  AND COALESCE((SELECT value FROM settings WHERE key = 'sms_enabled'), 'false') <> 'true';
