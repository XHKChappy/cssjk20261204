from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
crypto = (ROOT / "src/crypto.ts").read_text(encoding="utf-8")
source = (ROOT / "src/index.ts").read_text(encoding="utf-8")
ui = (ROOT / "public/app.js").read_text(encoding="utf-8")

match = re.search(r"WORKER_PBKDF2_ITERATIONS\s*=\s*([0-9_]+)", crypto)
assert match, "Worker PBKDF2 iteration constant missing"
iterations = int(match.group(1).replace("_", ""))
assert 1 <= iterations <= 100_000, iterations
assert "iterations:WORKER_PBKDF2_ITERATIONS" in crypto
assert "export async function verifyPassword(password:string,salt:string,hash:string)" in crypto
assert source.count("await verifyPassword(") >= 2, "login and settings verification must use shared verifier"
assert "await passwordHash(loginPass)" in source and "await passwordHash(settingsPass)" in source
# The browser vault is intentionally separate from Worker account-password hashing.
assert "iterations:310000" in ui, "browser vault KDF was unexpectedly altered"
print("PASS: Worker PBKDF2-SHA256 uses <=100,000 iterations")
print("PASS: setup, login, and settings-password verification share the compatible implementation")
print("PASS: browser-side vault KDF remains independent")
