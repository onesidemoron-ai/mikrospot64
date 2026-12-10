-- Apply the recommended defaults to existing installations.
UPDATE plans SET idle_timeout_min = 5
WHERE code = 'free' AND idle_timeout_min = 1;

UPDATE settings SET value = '4'
WHERE key = 'idle_traffic_threshold_kb' AND value = '1';
