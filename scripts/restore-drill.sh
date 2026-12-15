#!/usr/bin/env bash
# Exercice de restauration : vérifie qu'une sauvegarde de la base permet
# de redémarrer le portail et de répondre en bonne santé.
# Prérequis : binaire compilé (cargo build), python3, curl.
set -euo pipefail

cd "$(dirname "$0")/.."
BIN=./target/debug/captive-portal
WORK=$(mktemp -d)
trap 'kill ${SRV_PID:-} 2>/dev/null || true; rm -rf "$WORK"' EXIT
[ -x "$BIN" ] || { echo "Binaire manquant : lancez cargo build"; exit 1; }

openssl rand -hex 32 > "$WORK/master.key"

# 1. Base « de production » avec des données réelles
DB_PROD="$WORK/portal.db"
MASTER_KEY_FILE="$WORK/master.key" DB_PATH="$DB_PROD" \
PORTAL_LISTEN=127.0.0.1:18190 ADMIN_LISTEN=127.0.0.1:18191 \
ADMIN_PASSWORD=Exercice-Restore-2026 "$BIN" > "$WORK/prod.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 30); do
  curl -sf http://127.0.0.1:18191/healthz > /dev/null && break
  sleep 0.3
done
CSRF=$(curl -s -c "$WORK/jar" http://127.0.0.1:18191/login | grep -o 'name="_csrf" value="[^"]*"' | cut -d'"' -f4)
curl -s -b "$WORK/jar" -c "$WORK/jar" -o /dev/null \
  -d "username=admin&password=Exercice-Restore-2026&_csrf=$CSRF" \
  http://127.0.0.1:18191/login
kill $SRV_PID; wait $SRV_PID 2>/dev/null || true

python3 - "$DB_PROD" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
n = c.execute("SELECT COUNT(*) FROM admin_users").fetchone()[0]
assert n >= 1, "base de production sans données"
print(f"Données de production : {n} compte(s) admin")
PY

# 2. Sauvegarde cohérente (API backup de SQLite), puis perte de l'original
DB_SAVE="$WORK/portal-sauvegarde.db"
python3 - "$DB_PROD" "$DB_SAVE" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1])
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
dst.close(); src.close()
PY
rm -f "$DB_PROD"

# 3. Restauration et redémarrage
cp "$DB_SAVE" "$DB_PROD"
MASTER_KEY_FILE="$WORK/master.key" DB_PATH="$DB_PROD" \
PORTAL_LISTEN=127.0.0.1:18190 ADMIN_LISTEN=127.0.0.1:18191 \
ADMIN_PASSWORD=Exercice-Restore-2026 "$BIN" > "$WORK/restore.log" 2>&1 &
SRV_PID=$!

# 4. Contrôles : /healthz OK + compte admin restauré utilisable
for _ in $(seq 1 30); do
  curl -sf http://127.0.0.1:18191/healthz > "$WORK/health.json" && break
  sleep 0.3
done
grep -q '"status":"ok"' "$WORK/health.json" || {
  echo "ÉCHEC : /healthz ne répond pas ok après restauration"; cat "$WORK/health.json"; exit 1;
}
curl -sf -c "$WORK/jar2" http://127.0.0.1:18191/login > "$WORK/login.html"
CSRF2=$(grep -o 'name="_csrf" value="[^"]*"' "$WORK/login.html" | cut -d'"' -f4)
CODE=$(curl -s -b "$WORK/jar2" -c "$WORK/jar2" -o /dev/null -w '%{http_code}' \
  -d "username=admin&password=Exercice-Restore-2026&_csrf=$CSRF2" \
  http://127.0.0.1:18191/login)
[ "$CODE" = "303" ] || { echo "ÉCHEC : login impossible après restauration (HTTP $CODE)"; exit 1; }

echo "EXERCICE DE RESTAURATION : OK (base restaurée, /healthz ok, authentification fonctionnelle)"
