#!/usr/bin/env bash
# Smoke PostgreSQL : vérifie que le portail démarre avec DB_BACKEND=postgres,
# que /healthz répond, qu'une connexion admin fonctionne et qu'un voucher est créé.
set -euo pipefail

WORK=$(mktemp -d /tmp/pg-smoke-XXXXXX)
trap 'kill "${BIN_PID:-}" 2>/dev/null || true; pkill -x captive-portal 2>/dev/null || true' EXIT

: "${DATABASE_URL:?DATABASE_URL doit pointer vers une base PostgreSQL vide (ex: postgresql://portail:pass@localhost:5432/portail)}"
BIN="${BIN:-./target/debug/captive-portal}"

openssl rand -hex 32 > "$WORK/master.key"

DB_BACKEND=postgres \
DATABASE_URL="$DATABASE_URL" \
MASTER_KEY_FILE="$WORK/master.key" \
PORTAL_LISTEN=127.0.0.1:18080 \
ADMIN_LISTEN=127.0.0.1:18081 \
ADMIN_PASSWORD="SmokePg!2026xyz" \
"$BIN" > "$WORK/portail.log" 2>&1 &
BIN_PID=$!

for i in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18081/healthz > "$WORK/healthz.json" 2>/dev/null; then
    break
  fi
  sleep 1
  [ "$i" = 30 ] && { echo "ÉCHEC : /healthz injoignable"; cat "$WORK/portail.log"; exit 1; }
done

grep -q '"status":"ok"' "$WORK/healthz.json" || { echo "ÉCHEC : statut healthz inattendu"; cat "$WORK/healthz.json"; exit 1; }
echo "OK : /healthz -> $(cat "$WORK/healthz.json")"

# Connexion admin (CSRF puis POST)
LOGIN=$(curl -s -c "$WORK/cookies" http://127.0.0.1:18081/login)
CSRF=$(echo "$LOGIN" | grep -o 'name="_csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')
[ -n "$CSRF" ] || { echo "ÉCHEC : CSRF introuvable sur /login"; exit 1; }
curl -s -b "$WORK/cookies" -c "$WORK/cookies" -o /dev/null \
  -d "_csrf=$CSRF&username=admin&password=SmokePg!2026xyz" \
  http://127.0.0.1:18081/login
curl -sf -b "$WORK/cookies" http://127.0.0.1:18081/ > /dev/null \
  || { echo "ÉCHEC : page d'accueil admin inaccessible après connexion"; exit 1; }
echo "OK : connexion admin sur PostgreSQL"

# Création d'un voucher (chemin d'écriture complet : hash + pepper + INSERT)
VCSRF=$(curl -s -b "$WORK/cookies" http://127.0.0.1:18081/ | grep -o 'name="_csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')
[ -n "$VCSRF" ] || { echo "ÉCHEC : CSRF introuvable sur la page d'accueil"; exit 1; }
curl -sf -b "$WORK/cookies" -o "$WORK/voucher.html" \
  -d "_csrf=$VCSRF&duration_minutes=120&max_devices=3&expires_at=" \
  http://127.0.0.1:18081/vouchers \
  || { echo "ÉCHEC : création de voucher refusée"; exit 1; }
CODE=$(grep -oE '[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}' "$WORK/voucher.html" | head -1)
[ -n "$CODE" ] || { echo "ÉCHEC : code de voucher absent de la page de confirmation"; exit 1; }
echo "OK : création de voucher sur PostgreSQL"

# Page portail : les réglages doivent venir de la base (get_setting sur PostgreSQL)
curl -sf "http://127.0.0.1:18080/guest/s/default/?id=de:ad:be:ef:00:01" | grep -q "Accès Wi-Fi Invité" \
  || { echo "ÉCHEC : réglages du portail non lus depuis PostgreSQL"; exit 1; }
echo "OK : réglages du portail lus depuis PostgreSQL"

# Réclamation du voucher via le portail (chemin d'authentification complet)
curl -sf -o /dev/null \
  --data-urlencode "client_mac=de:ad:be:ef:00:01" \
  --data-urlencode "code=$CODE" \
  --data-urlencode "consent=on" \
  "http://127.0.0.1:18080/guest/s/default/authorize" \
  || { echo "ÉCHEC : réclamation du voucher via le portail refusée"; exit 1; }
echo "OK : voucher réclamé via le portail (DRY-RUN)"

echo "Smoke PostgreSQL : tout est vert."
