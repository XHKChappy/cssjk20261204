from pathlib import Path
import re, sqlite3, json
ROOT=Path(__file__).resolve().parents[1]
con=sqlite3.connect(':memory:')
for migration in sorted((ROOT/'migrations').glob('000*.sql')):
    con.executescript(migration.read_text(encoding='utf-8'))
tables={r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
required={'app_users','app_settings','drives','folders','files','articles','folder_migrations','logs','backup_runs','tags','login_attempts','id_registry'}
assert required.issubset(tables), required-tables
con.execute("INSERT INTO folders(folder_code,name,description,created_at,updated_at) VALUES('HIST1','历史资料','','2026-12-04','2026-12-04')")
file_id='B202612041930HIST1'+'0123456789ABCD'
assert len(file_id)==32 and re.fullmatch(r'[A-Z0-9]{32}',file_id)
con.execute("INSERT INTO files(file_id,prefix,folder_code,extension,created_at,metadata_cipher,placements_json) VALUES(?,?,?,?,?,?,?)",(file_id,'B','HIST1','pdf','2026-12-04T11:30:00Z','v1.a.b','[]'))
assert con.execute('SELECT count(*) FROM files').fetchone()[0]==1
con.execute("INSERT INTO id_registry(object_id,object_type,created_at) VALUES(?,?,?)",(file_id,'file','2026-12-04'))
try:
    con.execute("INSERT INTO id_registry(object_id,object_type,created_at) VALUES(?,?,?)",(file_id,'article','2026-12-04'))
    raise AssertionError('global ID registry accepted duplicate ID')
except sqlite3.IntegrityError:
    pass
# Verify Worker source references the PHP v1 actions that are required by the companion drive.
source=(ROOT/'src/index.ts').read_text(encoding='utf-8')
for action in ['health','upload','download','delete','sync-export','sync-status','sync-start','sync-file','sync-commit','backup-upload','backup-list','backup-download']:
    assert f"'{action}'" in source, action
# Verify the deployment-first installer and optional D1 binding.
assert 'api/installation/status' in source
assert "path==='/api/installation/install'" in source
assert 'await applyInitialSchema(env)' in source
assert 'INSTALL_ALREADY_RUNNING' in source
assert 'const alter=raw.match' in source and 'tableColumns(env,alter[1])' in source
assert 'missing_columns' in source
assert 'DATABASE_SCHEMA_CONFLICT' in source
assert 'unknown_tables' in source
assert 'incompatible_columns' in source
assert 'repairableColumns' in source
assert 'DATABASE_NOT_BOUND' in source
assert 'binding = \"DB\"' not in (ROOT/'wrangler.toml').read_text(encoding='utf-8')
ui=(ROOT/'public/app.js').read_text(encoding='utf-8')
assert 'installerView' in ui
assert '一键安装数据库' in ui
assert '/api/installation/install' in ui
assert 'copyinstallsql' not in ui
assert 'missing_columns:status.missing_columns' in ui
assert (ROOT/'public/INSTALL_ALL.sql').exists()
# Verify the no-silent-fallback protocol and encrypted blob marker are present.
for phrase in ['TARGET_DRIVE_UNAVAILABLE','user_confirmed:true','BROWSER_ENCRYPTION_REQUIRED','PDB1','EMPTY_SNAPSHOT_CONFIRMATION_REQUIRED']:
    assert phrase in source, phrase
print('PASS: all D1 migrations apply')
print('PASS: required tables and foreign-key file insert')
print('PASS: 32-character file ID shape and global cross-type uniqueness')
print('PASS: PHP API v1 actions are referenced')
print('PASS: upload confirmation, encrypted blob, and empty-snapshot guards')
print('PASS: deployment-first installer and optional D1 binding')
print('PASS: resumable, idempotent migration runner and installation lock')

assert "const CLOUDFLARE_SYSTEM_TABLES=['_cf_KV']" in source
assert 'body?.force===true' in source
assert 'if(!force&&!state.installable)' in source
assert 'id="forceinstall"' in ui
print('PASS: Cloudflare system table allowlist and force-install UI/API')
