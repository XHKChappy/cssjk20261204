from pathlib import Path
root=Path(__file__).resolve().parents[1]
src=(root/'src/index.ts').read_text(encoding='utf-8')
ui=(root/'public/app.js').read_text(encoding='utf-8')
types=(root/'src/types.ts').read_text(encoding='utf-8')
crypto=(root/'src/crypto.ts').read_text(encoding='utf-8')
docs=(root/'docs/安装部署教程.md').read_text(encoding='utf-8')
assert "path==='/api/setup'&&method==='POST'" in src
setup=src.split("if(path==='/api/setup'&&method==='POST')",1)[1].split("if(path==='/api/login'",1)[0]
assert "cf-access-jwt-assertion" not in setup
assert "ALREADY_INITIALIZED" in setup
assert "INSERT INTO app_users(id,username" in setup
assert 'bootstrap_token' not in setup
assert 'BOOTSTRAP_TOKEN' not in setup
assert "loginPass.length<6" in setup and "settingsPass.length<6" in setup
assert "loginName===settingsName" in setup and "loginPass===settingsPass" in setup
assert "runtimeSecret(env,'session')" in setup and "runtimeSecret(env,'app')" in setup
assert 'WORKER_PBKDF2_ITERATIONS = 100_000' in crypto
assert 'iterations:WORKER_PBKDF2_ITERATIONS' in crypto
assert 'iterations:310000' not in crypto
assert "auto_login:true" in setup and "set-cookie" in setup
assert "key NOT LIKE '_runtime_%'" in src
assert "k.startsWith('_runtime_')" in src
assert "value=\"admin\"" in ui and "value=\"settings-admin\"" in ui
assert '创建账户并进入系统' in ui
assert '初始化令牌 BOOTSTRAP_TOKEN' not in ui
assert '至少 12 位' not in ui
assert '配置三个 Worker Secrets' not in ui
assert '无需 Cloudflare Access' in docs and '公开的一次性入口' in docs
assert 'APP_SECRET' in types and 'SESSION_SECRET' in types
print('PASS: public one-time first-admin endpoint; no Access/bootstrap token required')
print('PASS: 6-character minimum, distinct credentials, and default username examples')
print('PASS: runtime keys generated automatically; setup issues session cookie')
print('PASS: setup UI removes manual secrets and drive API key fields')
print('PASS: Worker PBKDF2 iterations stay within Cloudflare Web Crypto limit')
print('PASS: public one-time registration warning documented')
