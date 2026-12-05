// Generated from public/INSTALL_ALL.sql. Keep this in sync with migrations 0001-0006.
export const INITIAL_SCHEMA_SQL = String.raw`-- Personal Database D1 initial schema. Execute exactly once on a NEW, EMPTY D1 database.
-- This script applies migrations 0001 through 0006 and records them for future Wrangler migration runs.
CREATE TABLE IF NOT EXISTS d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL);

-- ===== 0001_init.sql =====
CREATE TABLE IF NOT EXISTS app_users (
  id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL UNIQUE,
  password_salt TEXT NOT NULL, password_hash TEXT NOT NULL,
  settings_salt TEXT NOT NULL, settings_hash TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS drives (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, drive_type TEXT NOT NULL CHECK(drive_type IN ('data','replica','backup')),
  domains_json TEXT NOT NULL, api_secret_enc TEXT NOT NULL, sync_secret_enc TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100, enabled INTEGER NOT NULL DEFAULT 1,
  last_health_json TEXT, last_checked_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS folders (
  folder_code TEXT PRIMARY KEY CHECK(length(folder_code)=5), name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
  file_id TEXT PRIMARY KEY CHECK(length(file_id)=32), prefix TEXT NOT NULL, folder_code TEXT NOT NULL,
  extension TEXT NOT NULL, mime TEXT NOT NULL DEFAULT 'application/octet-stream',
  created_at TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0, sha256 TEXT,
  encrypted INTEGER NOT NULL DEFAULT 1, metadata_cipher TEXT NOT NULL,
  placements_json TEXT NOT NULL DEFAULT '[]', deleted_at TEXT,
  FOREIGN KEY(folder_code) REFERENCES folders(folder_code)
);
CREATE INDEX IF NOT EXISTS idx_files_created ON files(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_files_folder ON files(folder_code);
CREATE INDEX IF NOT EXISTS idx_files_prefix ON files(prefix);
CREATE TABLE IF NOT EXISTS articles (
  article_id TEXT PRIMARY KEY CHECK(length(article_id)=32), folder_code TEXT NOT NULL,
  syntax TEXT NOT NULL CHECK(syntax IN ('markdown','html')), created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL, content_cipher TEXT NOT NULL, attachment_ids_json TEXT NOT NULL DEFAULT '[]',
  deleted_at TEXT, FOREIGN KEY(folder_code) REFERENCES folders(folder_code)
);
CREATE TABLE IF NOT EXISTS folder_migrations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, folder_code TEXT NOT NULL, old_path TEXT NOT NULL,
  new_path TEXT NOT NULL, changed_at TEXT NOT NULL, note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, level TEXT NOT NULL,
  action TEXT NOT NULL, detail_json TEXT NOT NULL, request_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_logs_created ON logs(created_at DESC);
CREATE TABLE IF NOT EXISTS backup_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, status TEXT NOT NULL,
  filename TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0, detail_json TEXT NOT NULL DEFAULT '{}'
);

INSERT OR IGNORE INTO d1_migrations(name) VALUES('0001_init.sql');

-- ===== 0002_seed.sql =====
INSERT OR IGNORE INTO app_settings(key,value,updated_at) VALUES
 ('id_prefix_map','{"default":"B","audio":"B","video":"C","image":"D","document":"E","archive":"F","other":"G"}',datetime('now')),
 ('max_excerpt_chars','1000',datetime('now')),
 ('backup_interval_days','5',datetime('now')),
 ('folder_map_version','1',datetime('now')),
 ('replica_sync_interval_minutes','60',datetime('now'));

INSERT OR IGNORE INTO d1_migrations(name) VALUES('0002_seed.sql');

-- ===== 0003_relations.sql =====
ALTER TABLE files ADD COLUMN related_ids_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE files ADD COLUMN category TEXT NOT NULL DEFAULT '';
ALTER TABLE files ADD COLUMN source_name TEXT NOT NULL DEFAULT '';
ALTER TABLE files ADD COLUMN trashed_at TEXT;
CREATE TABLE IF NOT EXISTS tags (tag TEXT PRIMARY KEY, usage_count INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL);

INSERT OR IGNORE INTO d1_migrations(name) VALUES('0003_relations.sql');

-- ===== 0004_settings_username.sql =====
ALTER TABLE app_users ADD COLUMN settings_username TEXT NOT NULL DEFAULT 'settings-admin';

INSERT OR IGNORE INTO d1_migrations(name) VALUES('0004_settings_username.sql');

-- ===== 0005_login_rate_limit.sql =====
CREATE TABLE IF NOT EXISTS login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_hash TEXT NOT NULL,
  attempted_at TEXT NOT NULL,
  success INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time ON login_attempts(ip_hash, attempted_at DESC);

INSERT OR IGNORE INTO d1_migrations(name) VALUES('0005_login_rate_limit.sql');

-- ===== 0006_global_id_registry.sql =====
CREATE TABLE IF NOT EXISTS id_registry (
  object_id TEXT PRIMARY KEY CHECK(length(object_id)=32),
  object_type TEXT NOT NULL CHECK(object_type IN ('file','article','reserved')),
  created_at TEXT NOT NULL
);
INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at)
SELECT file_id,'file',created_at FROM files;
INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at)
SELECT article_id,'article',created_at FROM articles;

INSERT OR IGNORE INTO d1_migrations(name) VALUES('0006_global_id_registry.sql');
`;
