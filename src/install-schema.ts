import type { Env } from './types';
import { randomToken } from './crypto';

export const REQUIRED_MIGRATIONS = [
  '0001_init.sql',
  '0002_seed.sql',
  '0003_relations.sql',
  '0004_settings_username.sql',
  '0005_login_rate_limit.sql',
  '0006_global_id_registry.sql'
];

export const REQUIRED_TABLES = [
  'app_users',
  'app_settings',
  'drives',
  'folders',
  'files',
  'articles',
  'folder_migrations',
  'logs',
  'backup_runs',
  'tags',
  'login_attempts',
  'id_registry'
];

export async function applyMigrationsOrRepair(env: Env, reset = false): Promise<{ ok: boolean; message: string }> {
  if (!env.DB) throw new Error('D1 数据库尚未绑定');

  if (reset) {
    // 按外键依赖反序安全清理所有旧表
    await env.DB.exec(`
      DROP TABLE IF EXISTS files;
      DROP TABLE IF EXISTS articles;
      DROP TABLE IF EXISTS folder_migrations;
      DROP TABLE IF EXISTS id_registry;
      DROP TABLE IF EXISTS tags;
      DROP TABLE IF EXISTS backup_runs;
      DROP TABLE IF EXISTS logs;
      DROP TABLE IF EXISTS login_attempts;
      DROP TABLE IF EXISTS drives;
      DROP TABLE IF EXISTS folders;
      DROP TABLE IF EXISTS app_settings;
      DROP TABLE IF EXISTS app_users;
      DROP TABLE IF EXISTS d1_migrations;
    `);
  }

  // 1. 创建迁移跟踪表
  await env.DB.exec(`
    CREATE TABLE IF NOT EXISTS d1_migrations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE,
      applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
    );
  `);

  // 2. 创建核心基础表
  await env.DB.exec(`
    CREATE TABLE IF NOT EXISTS app_users (
      id INTEGER PRIMARY KEY CHECK(id=1),
      username TEXT NOT NULL UNIQUE,
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      settings_salt TEXT NOT NULL,
      settings_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS drives (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      drive_type TEXT NOT NULL CHECK(drive_type IN ('data','replica','backup')),
      domains_json TEXT NOT NULL,
      api_secret_enc TEXT NOT NULL,
      sync_secret_enc TEXT NOT NULL,
      priority INTEGER NOT NULL DEFAULT 100,
      enabled INTEGER NOT NULL DEFAULT 1,
      last_health_json TEXT,
      last_checked_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS folders (
      folder_code TEXT PRIMARY KEY CHECK(length(folder_code)=5),
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS files (
      file_id TEXT PRIMARY KEY CHECK(length(file_id)=32),
      prefix TEXT NOT NULL,
      folder_code TEXT NOT NULL,
      extension TEXT NOT NULL,
      mime TEXT NOT NULL DEFAULT 'application/octet-stream',
      created_at TEXT NOT NULL,
      bytes INTEGER NOT NULL DEFAULT 0,
      sha256 TEXT,
      encrypted INTEGER NOT NULL DEFAULT 1,
      metadata_cipher TEXT NOT NULL,
      placements_json TEXT NOT NULL DEFAULT '[]',
      deleted_at TEXT,
      FOREIGN KEY(folder_code) REFERENCES folders(folder_code)
    );
    CREATE TABLE IF NOT EXISTS articles (
      article_id TEXT PRIMARY KEY CHECK(length(article_id)=32),
      folder_code TEXT NOT NULL,
      syntax TEXT NOT NULL CHECK(syntax IN ('markdown','html')),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      content_cipher TEXT NOT NULL,
      attachment_ids_json TEXT NOT NULL DEFAULT '[]',
      deleted_at TEXT,
      FOREIGN KEY(folder_code) REFERENCES folders(folder_code)
    );
    CREATE TABLE IF NOT EXISTS folder_migrations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      folder_code TEXT NOT NULL,
      old_path TEXT NOT NULL,
      new_path TEXT NOT NULL,
      changed_at TEXT NOT NULL,
      note TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      created_at TEXT NOT NULL,
      level TEXT NOT NULL,
      action TEXT NOT NULL,
      detail_json TEXT NOT NULL,
      request_id TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS backup_runs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      created_at TEXT NOT NULL,
      status TEXT NOT NULL,
      filename TEXT NOT NULL,
      bytes INTEGER NOT NULL DEFAULT 0,
      detail_json TEXT NOT NULL DEFAULT '{}'
    );
    CREATE TABLE IF NOT EXISTS tags (
      tag TEXT PRIMARY KEY,
      usage_count INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS login_attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip_hash TEXT NOT NULL,
      attempted_at TEXT NOT NULL,
      success INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS id_registry (
      object_id TEXT PRIMARY KEY CHECK(length(object_id)=32),
      object_type TEXT NOT NULL CHECK(object_type IN ('file','article','reserved')),
      created_at TEXT NOT NULL
    );
  `);

  // 3. 幂等检查并补充 files 表可能缺失的字段（防止 duplicate column 错误）
  try {
    const fileCols = await env.DB.prepare("PRAGMA table_info(files)").all<{ name: string }>();
    const fileColNames = new Set((fileCols.results || []).map(r => r.name));
    if (!fileColNames.has('related_ids_json')) {
      await env.DB.exec("ALTER TABLE files ADD COLUMN related_ids_json TEXT NOT NULL DEFAULT '[]';");
    }
    if (!fileColNames.has('category')) {
      await env.DB.exec("ALTER TABLE files ADD COLUMN category TEXT NOT NULL DEFAULT '';");
    }
    if (!fileColNames.has('source_name')) {
      await env.DB.exec("ALTER TABLE files ADD COLUMN source_name TEXT NOT NULL DEFAULT '';");
    }
    if (!fileColNames.has('trashed_at')) {
      await env.DB.exec("ALTER TABLE files ADD COLUMN trashed_at TEXT;");
    }
  } catch (e) {
    console.warn('检查 files 字段提示:', e);
  }

  // 4. 幂等检查并补充 app_users 表可能缺失的字段
  try {
    const userCols = await env.DB.prepare("PRAGMA table_info(app_users)").all<{ name: string }>();
    const userColNames = new Set((userCols.results || []).map(r => r.name));
    if (!userColNames.has('settings_username')) {
      await env.DB.exec("ALTER TABLE app_users ADD COLUMN settings_username TEXT NOT NULL DEFAULT 'settings-admin';");
    }
  } catch (e) {
    console.warn('检查 app_users 字段提示:', e);
  }

  // 5. 补充索引
  await env.DB.exec(`
    CREATE INDEX IF NOT EXISTS idx_files_created ON files(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_files_folder ON files(folder_code);
    CREATE INDEX IF NOT EXISTS idx_files_prefix ON files(prefix);
    CREATE INDEX IF NOT EXISTS idx_logs_created ON logs(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time ON login_attempts(ip_hash, attempted_at DESC);
  `);

  // 6. 默认系统设置
  await env.DB.exec(`
    INSERT OR IGNORE INTO app_settings(key,value,updated_at) VALUES
     ('id_prefix_map','{"default":"B","audio":"B","video":"C","image":"D","document":"E","archive":"F","other":"G"}',datetime('now')),
     ('max_excerpt_chars','1000',datetime('now')),
     ('backup_interval_days','5',datetime('now')),
     ('folder_map_version','1',datetime('now')),
     ('replica_sync_interval_minutes','60',datetime('now'));
  `);

  // 7. 注册所有迁移记录，防止 Wrangler/D1 迁移重复执行
  for (const m of REQUIRED_MIGRATIONS) {
    await env.DB.prepare("INSERT OR IGNORE INTO d1_migrations(name) VALUES (?)").bind(m).run();
  }

  // 8. 全局 ID 补充
  try {
    await env.DB.exec(`
      INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at)
      SELECT file_id,'file',created_at FROM files;
      INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at)
      SELECT article_id,'article',created_at FROM articles;
    `);
  } catch (e) {
    console.warn('补充 id_registry 提示:', e);
  }

  // 9. 自动初始化安全密钥（保存在 app_settings 中，免去用户手动配置 Cloudflare Secrets）
  try {
    const sysSession = await env.DB.prepare("SELECT value FROM app_settings WHERE key='sys_SESSION_SECRET'").first<{value:string}>();
    if (!sysSession?.value) {
      const s = randomToken(32);
      await env.DB.prepare("INSERT OR REPLACE INTO app_settings(key,value,updated_at) VALUES ('sys_SESSION_SECRET',?,datetime('now'))").bind(s).run();
    }
    const sysApp = await env.DB.prepare("SELECT value FROM app_settings WHERE key='sys_APP_SECRET'").first<{value:string}>();
    if (!sysApp?.value) {
      const a = randomToken(32);
      await env.DB.prepare("INSERT OR REPLACE INTO app_settings(key,value,updated_at) VALUES ('sys_APP_SECRET',?,datetime('now'))").bind(a).run();
    }
  } catch (e) {
    console.warn('初始化安全密钥提示:', e);
  }

  return { ok: true, message: '数据库结构已成功初始化/自动修复完成。' };
}

// 静态兼容全量 SQL（用于离线文档或外部检查）
export const INITIAL_SCHEMA_SQL = String.raw`-- Personal Database D1 initial schema.
CREATE TABLE IF NOT EXISTS d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL);
CREATE TABLE IF NOT EXISTS app_users (
  id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL UNIQUE,
  password_salt TEXT NOT NULL, password_hash TEXT NOT NULL,
  settings_salt TEXT NOT NULL, settings_hash TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  settings_username TEXT NOT NULL DEFAULT 'settings-admin'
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
  related_ids_json TEXT NOT NULL DEFAULT '[]', category TEXT NOT NULL DEFAULT '',
  source_name TEXT NOT NULL DEFAULT '', trashed_at TEXT,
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
CREATE TABLE IF NOT EXISTS tags (tag TEXT PRIMARY KEY, usage_count INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ip_hash TEXT NOT NULL, attempted_at TEXT NOT NULL, success INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time ON login_attempts(ip_hash, attempted_at DESC);
CREATE TABLE IF NOT EXISTS id_registry (
  object_id TEXT PRIMARY KEY CHECK(length(object_id)=32),
  object_type TEXT NOT NULL CHECK(object_type IN ('file','article','reserved')),
  created_at TEXT NOT NULL
);
INSERT OR IGNORE INTO app_settings(key,value,updated_at) VALUES
 ('id_prefix_map','{"default":"B","audio":"B","video":"C","image":"D","document":"E","archive":"F","other":"G"}',datetime('now')),
 ('max_excerpt_chars','1000',datetime('now')),
 ('backup_interval_days','5',datetime('now')),
 ('folder_map_version','1',datetime('now')),
 ('replica_sync_interval_minutes','60',datetime('now'));
INSERT OR IGNORE INTO d1_migrations(name) VALUES
 ('0001_init.sql'), ('0002_seed.sql'), ('0003_relations.sql'), ('0004_settings_username.sql'), ('0005_login_rate_limit.sql'), ('0006_global_id_registry.sql');
`;
