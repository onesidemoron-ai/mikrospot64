-- The demo plans were seeded with a daily allowance twice the plan traffic.
-- That looked like "twice as much traffic after the limit". Align only the
-- untouched seed values; custom plans are left as the operator configured them.
UPDATE plans SET daily_bytes = traffic_bytes
WHERE (code = 'free'    AND traffic_bytes = 1073741824  AND daily_bytes = 2147483648)
   OR (code = 'voucher' AND traffic_bytes = 5368709120  AND daily_bytes = 10737418240)
   OR (code = 'day'     AND traffic_bytes = 10737418240 AND daily_bytes = 21474836480);
