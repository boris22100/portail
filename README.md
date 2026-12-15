# BoWiz Portail

[![CI & Docker Release](https://github.com/boris22100/portail/actions/workflows/ci.yml/badge.svg)](https://github.com/boris22100/portail/actions/workflows/ci.yml)

Serveur de portail captif externe ultra-léger écrit en **Rust**, conçu pour les contrôleurs **UniFi** (et extensible à d'autres constructeurs via un trait dédié). Packagé en binaire statique dans une image Docker `FROM scratch` (`linux/amd64` et `linux/arm64`) avec **0 CVE système**.

## Fonctionnalités

- **Portail invité personnalisable** : titre, sous-titre, couleur principale, mention RGPD et 3 thèmes intégrés (**BoWiz**, **Clair**, **Sombre**).
- **Méthodes d'authentification** : mot de passe partagé (hashé Argon2id) et bons d'accès / vouchers (durée, nombre d'appareils max, quotas).
- **Architecture isolée** : port public (`:8080`) séparé de l'interface d'administration (`:8081`).
- **RGPD *Privacy by Design*** : zéro dépendance externe (aucun CDN, aucune police tierce), minimisation des données (MAC + horodatage uniquement) et purge automatique des sessions expirées.
- **Accessibilité** : conforme **WCAG 2.1 AA** (vérifié en CI via `pa11y`).

## Déploiement rapide (Docker Compose)

```bash
mkdir -p portail/{data,secrets} && cd portail
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > secrets/master.key
chmod 600 secrets/master.key
sudo chown -R 65532:65532 data secrets/master.key
```

Crée un fichier `docker-compose.yml` :

```yaml
services:
  captive-portal:
    image: ghcr.io/boris22100/portail:0.1.0
    container_name: captive-portal
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:size=16M,noexec,nosuid
    ports:
      - "127.0.0.1:8080:8080" # Portail invité (derrière reverse proxy HTTPS)
      - "127.0.0.1:8081:8081" # Administration (réseau privé / VPN uniquement)
    volumes:
      - ./data:/data:rw
    secrets:
      - master_encryption_key
    environment:
      - DB_PATH=/data/portal.db
      - PORTAL_LISTEN=0.0.0.0:8080
      - ADMIN_LISTEN=0.0.0.0:8081
      - MASTER_KEY_FILE=/run/secrets/master_encryption_key
      - ADMIN_USER=admin
      - ADMIN_PASSWORD=ChangeMeSuperSecret!
      # Connexion UniFi (laisser commenté pour le mode DRY-RUN)
      # - UNIFI_URL=https://192.168.1.1
      # - UNIFI_USER=captive-api
      # - UNIFI_PASS=mot_de_passe_api
      # - UNIFI_IS_OS=true
      # - UNIFI_INSECURE_TLS=true
    healthcheck:
      test: ["CMD", "/captive-portal", "healthcheck"]
      interval: 30s
      timeout: 3s
      retries: 3

secrets:
  master_encryption_key:
    file: ./secrets/master.key
```

Lance le conteneur :

```bash
docker compose up -d
```

## Configuration côté UniFi

1. Dans **Settings > Insights / Hotspot Manager > Landing Page**, active **External Portal Server**.
2. Renseigne l'adresse IP ou le nom de domaine de ton serveur (exposé via reverse proxy sur `:8080`).
3. Crée un compte administrateur local dédié sur ton contrôleur UniFi (droits *Hotspot Operator* ou *Admin* réseau) et renseigne `UNIFI_URL`, `UNIFI_USER` et `UNIFI_PASS`.

## CI locale

Un script permet de lancer localement les tests unitaires Rust, Gitleaks, Trivy et l'audit d'accessibilité `pa11y` :

```bash
./scripts/ci-local.sh
```
