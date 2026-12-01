ALTER TABLE subs ADD COLUMN app_user TEXT;
ALTER TABLE subs ADD COLUMN app_salt TEXT;
ALTER TABLE subs ADD COLUMN app_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS subs_app_user ON subs(lower(app_user));
