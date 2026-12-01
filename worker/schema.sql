CREATE TABLE IF NOT EXISTS subs(username TEXT PRIMARY KEY,name TEXT,plan TEXT,used REAL DEFAULT 0,quota REAL DEFAULT 0,expiry TEXT,online TEXT,updated TEXT,pin_hash TEXT,app_user TEXT,app_salt TEXT,app_hash TEXT,alerts TEXT DEFAULT '[]');
CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY,username TEXT,created TEXT);
CREATE TABLE IF NOT EXISTS attempts(k TEXT PRIMARY KEY,n INTEGER,t INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS subs_app_user ON subs(lower(app_user));
