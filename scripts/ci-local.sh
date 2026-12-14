#!/usr/bin/env bash
set -euo pipefail

echo "=== [1/4] Tests unitaires Rust ==="
docker run --rm -v "$(pwd):/app" -w /app rust:alpine sh -c "apk add -q musl-dev gcc && cargo test"

echo "=== [2/4] Scan secrets (Gitleaks) ==="
docker run --rm -v "$(pwd):/path" zricethezav/gitleaks:latest detect --source="/path" --no-git -v

echo "=== [3/4] Build & Scan vulnérabilités (Trivy) ==="
docker build -t portail:local .
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image --exit-code 1 --severity HIGH,CRITICAL portail:local

echo "=== [4/4] Audit Accessibilité (a11y - WCAG2AA) ==="
docker compose up -d
sleep 2
docker run --rm --network host -v "$(pwd)/.pa11y.json:/app/.pa11y.json:ro" ghcr.io/puppeteer/puppeteer:latest npx --yes pa11y --config /app/.pa11y.json --standard WCAG2AA "http://127.0.0.1:8080/guest/s/default/"

echo "[✓] CI locale 100% verte !"
