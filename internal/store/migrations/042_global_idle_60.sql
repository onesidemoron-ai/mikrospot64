-- Global idle timeout defaults to one hour on existing installations.
UPDATE settings SET value = '60'
WHERE key = 'idle_timeout_minutes' AND value = '0';
