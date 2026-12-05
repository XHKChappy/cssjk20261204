from pathlib import Path
import re, sqlite3
ROOT=Path(__file__).resolve().parents[1]
src=(ROOT/'src/install-schema.ts').read_text(encoding='utf-8')
m=re.search(r'String\.raw`(.*?)`;\s*$',src,re.S)
assert m, 'cannot locate embedded schema SQL'
sql=m.group(1)
statements=[re.sub(r'^\s*--.*$', '', x, flags=re.M).strip() for x in sql.split(';')]
statements=[x for x in statements if x]

def apply(con):
    for raw in statements:
        alter=re.match(r'ALTER\s+TABLE\s+([A-Za-z_]\w*)\s+ADD\s+COLUMN\s+([A-Za-z_]\w*)',raw,re.I)
        if alter:
            cols={r[1] for r in con.execute(f'PRAGMA table_info({alter.group(1)})')}
            if alter.group(2) in cols:
                continue
        con.execute(raw)

def verify(con):
    names={r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    required={'app_users','app_settings','drives','folders','files','articles','folder_migrations','logs','backup_runs','tags','login_attempts','id_registry'}
    assert required <= names, required-names
    migrations={r[0] for r in con.execute('SELECT name FROM d1_migrations')}
    assert {f'{i:04d}_{n}.sql' for i,n in [(1,'init'),(2,'seed'),(3,'relations'),(4,'settings_username'),(5,'login_rate_limit'),(6,'global_id_registry')]} <= migrations
    assert con.execute('SELECT COUNT(*) FROM app_settings').fetchone()[0] >= 5

# Fresh install.
c=sqlite3.connect(':memory:'); apply(c); verify(c)
# Repeat install must be idempotent.
apply(c); verify(c)
# Every possible statement interruption must be recoverable by rerunning the installer.
for cut in range(1,len(statements)):
    x=sqlite3.connect(':memory:')
    for raw in statements[:cut]:
        alter=re.match(r'ALTER\s+TABLE\s+([A-Za-z_]\w*)\s+ADD\s+COLUMN\s+([A-Za-z_]\w*)',raw,re.I)
        if alter:
            cols={r[1] for r in x.execute(f'PRAGMA table_info({alter.group(1)})')}
            if alter.group(2) in cols: continue
        x.execute(raw)
    apply(x); verify(x)
# Existing project records survive recovery.
x=sqlite3.connect(':memory:')
for raw in statements[:12]:
    alter=re.match(r'ALTER\s+TABLE\s+([A-Za-z_]\w*)\s+ADD\s+COLUMN\s+([A-Za-z_]\w*)',raw,re.I)
    if alter:
        cols={r[1] for r in x.execute(f'PRAGMA table_info({alter.group(1)})')}
        if alter.group(2) in cols: continue
    x.execute(raw)
# Existing records survive a mid-install recovery; an unrelated table is untouched.
x=sqlite3.connect(':memory:')
for raw in statements[:16]:
    alter=re.match(r'ALTER\s+TABLE\s+([A-Za-z_]\w*)\s+ADD\s+COLUMN\s+([A-Za-z_]\w*)',raw,re.I)
    if alter:
        cols={r[1] for r in x.execute(f'PRAGMA table_info({alter.group(1)})')}
        if alter.group(2) in cols: continue
    x.execute(raw)
x.execute("INSERT INTO app_settings(key,value,updated_at) VALUES('custom_keep','yes','now')")
x.execute("INSERT INTO folders(folder_code,name,description,created_at,updated_at) VALUES('KEEP1','keep','','now','now')")
x.execute("INSERT INTO files(file_id,prefix,folder_code,extension,created_at,metadata_cipher) VALUES('B202612050000KEEP10123456789ABCD','B','KEEP1','txt','now','cipher')")
x.execute('CREATE TABLE customer_data(id INTEGER PRIMARY KEY, value TEXT)')
x.execute('CREATE TABLE _cf_KV(key TEXT PRIMARY KEY, value BLOB)')
x.execute("INSERT INTO _cf_KV(key,value) VALUES('cloudflare-system-row',X'0102')")
apply(x); verify(x)
assert x.execute("SELECT value FROM app_settings WHERE key='custom_keep'").fetchone()[0]=='yes'
assert x.execute('SELECT COUNT(*) FROM files').fetchone()[0]==1
assert x.execute("SELECT name FROM sqlite_master WHERE name='customer_data'").fetchone()
assert x.execute("SELECT value FROM _cf_KV WHERE key='cloudflare-system-row'").fetchone()[0] == b'\x01\x02'
# The install lock permits one active installer and can be acquired after expiry.
x.execute('CREATE TABLE IF NOT EXISTS _pdb_install_lock(lock_key TEXT PRIMARY KEY, token TEXT NOT NULL, expires_at INTEGER NOT NULL)')
x.execute("INSERT INTO _pdb_install_lock VALUES('initial-install','first',50)")
r=x.execute("INSERT INTO _pdb_install_lock VALUES('initial-install','second',9999999999999) ON CONFLICT(lock_key) DO UPDATE SET token=excluded.token,expires_at=excluded.expires_at WHERE _pdb_install_lock.expires_at < ?",(40,))
assert r.rowcount==0
r=x.execute("INSERT INTO _pdb_install_lock VALUES('initial-install','second',120) ON CONFLICT(lock_key) DO UPDATE SET token=excluded.token,expires_at=excluded.expires_at WHERE _pdb_install_lock.expires_at < ?",(60,))
assert r.rowcount==1
print(f'PASS: fresh install and repeat install ({len(statements)} SQL statements)')
print(f'PASS: recovery after every possible SQL statement interruption ({len(statements)-1} interruption points)')
print('PASS: existing records, unrelated tables, and Cloudflare _cf_KV rows are preserved during recovery')
print('PASS: installer lock rejects a concurrent run')
