PRAGMA foreign_keys = ON;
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
