-- Local accounts managed from the admin panel. Their login and password are
-- verified by the RADIUS server and can be used on the standard HotSpot page.
ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''; 
