# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.
Le format est basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), et ce projet suit le [Versioning Sémantique](https://semver.org/lang/fr/).

## [0.1.0] - 2026-12-15

### Ajouté
- Serveur HTTP Rust (`Axum` + `Tokio`) avec séparation stricte du portail public (`:8080`) et de l'administration (`:8081`).
- Driver **UniFi** compatible UniFi OS (`/api/auth/login` + CSRF) et contrôleur classique (`/api/login`), avec mode *dry-run* intégré.
- Authentification invité par **mot de passe partagé** (Argon2id) et par **bons / vouchers** (SHA-256 + pepper via clé maître).
- Base de données **SQLite** embarquée (mode WAL) avec tâche de fond de purge RGPD automatique des sessions expirées.
- Interface d'administration : création de vouchers, personnalisation du portail et gestion du mot de passe invité.
- 3 thèmes pour le portail invité : **BoWiz** (sombre & émeraude), **Clair** et **Sombre**.
- Image Docker multi-architecture (`linux/amd64`, `linux/arm64`) basée sur `FROM scratch` avec healthcheck natif.
- Pipeline CI locale (`scripts/ci-local.sh`) et GitHub Actions : tests unitaires Rust, Gitleaks, Trivy (code + image), audit d'accessibilité WCAG 2.1 AA (`pa11y`) et publication GHCR.
