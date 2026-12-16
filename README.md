# BoWiz Portail

[![CI & Docker Release](https://github.com/boris22100/portail/actions/workflows/ci.yml/badge.svg)](https://github.com/boris22100/portail/actions/workflows/ci.yml)

Serveur de portail captif externe ultra-léger écrit en **Rust**, conçu pour les contrôleurs **UniFi** (et extensible à d'autres constructeurs via un trait dédié). Packagé en binaire statique dans une image Docker `FROM scratch` (`linux/amd64` et `linux/arm64`) avec **0 CVE système**.

## Fonctionnalités

- **Portail invité personnalisable** : titre, sous-titre, couleur principale, mention RGPD et 3 thèmes intégrés (**BoWiz**, **Clair**, **Sombre**). Page de connexion **bilingue** (`PORTAL_LANGS=fr,en` : sélecteur sur le portail, l'administration reste 100 % française).
- **Méthodes d'authentification** : mot de passe partagé (hashé Argon2id) et bons d'accès / vouchers (durée, nombre d'appareils max, quotas).
- **Architecture isolée** : port public (`:8080`) séparé de l'interface d'administration (`:8081`).
- **Comptes administrateurs multiples** : rôles `admin` / `observateur` (lecture seule), **2FA TOTP** (RFC 6238) par compte, révocation immédiate des sessions au changement de mot de passe.
- **Résilience** : si le contrôleur UniFi est injoignable, les autorisations sont mises en file d'attente et rejeuées automatiquement (mode dégradé affiché au client), avec **webhooks d'alerte** (`WEBHOOK_URL`) sur erreur driver, voucher épuisé et rafale d'échecs de connexion.
- **Backend de données au choix** : SQLite (défaut) ou **PostgreSQL** (`DB_BACKEND=postgres` + `DATABASE_URL`) pour les déploiements multi-réplicas.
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
    image: ghcr.io/boris22100/portail:latest # épinglez la version (ex. :0.2.0) pour maîtriser vos mises à jour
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
      - ADMIN_PASSWORD=Utilisez-Un-Mot-De-Passe-Fort-Ici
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

## Interface d'administration

L'administration est accessible sur `:8081` via une page de connexion (`/login`) protégée par
`ADMIN_USER` et `ADMIN_PASSWORD`. Le serveur **refuse de démarrer** si `ADMIN_PASSWORD` est absent,
trop court (< 12 caractères) ou correspond à un mot de passe par défaut connu. La session utilise
un cookie `HttpOnly` / `SameSite=Strict` avec protection CSRF, et les tentatives de connexion sont
limitées en débit.

Une section **Données personnelles (RGPD)** permet de rechercher, exporter (CSV) et effacer les
données associées à une adresse MAC (droits d'accès, de portabilité et à l'effacement).

L'interface comprend aussi la **liste des vouchers** (statut, suppression), la **liste des sessions
actives** avec révocation immédiate (déconnexion du client côté contrôleur UniFi), un **journal
d'audit** des actions d'administration (connexions, vouchers, effacements RGPD) et la **gestion des
comptes** (`/users` : création, rôles, 2FA TOTP avec QR code `otpauth://`).

Variables d'environnement complémentaires :

- `ALLOWED_REDIRECT_HOSTS` : liste d'hôtes (séparés par des virgules) vers lesquels le portail
  accepte de rediriger l'invité après connexion. **Non défini = aucune redirection externe**
  (protection contre l'open redirect).
- `SYSLOG_HOST` : `hôte:port` d'un collecteur syslog recevant les événements d'audit, avec
  `SYSLOG_PROTO` (`udp`/`tcp`), `SYSLOG_FORMAT` (`rfc3164`/`rfc5424`) et `SYSLOG_TLS`
  (TLS via rustls, encadrement RFC 6587).
- `WEBHOOK_URL` / `WEBHOOK_TOKEN` : webhook d'alerte (erreur du driver UniFi, voucher épuisé,
  rafale d'échecs de connexion admin).
- `PORTAL_LANGS` : langues activées sur la page de connexion client (ex. `fr,en` ; `fr` par défaut,
  choix mémorisé par `?lang=` puis `Accept-Language`).
- `DB_BACKEND` / `DATABASE_URL` : backend PostgreSQL (`DB_BACKEND=postgres`,
  `DATABASE_URL=postgresql://…`) au lieu de SQLite. Migrations appliquées au démarrage.
- `AUDIT_RETENTION_DAYS` : rétention du journal d'audit (purge automatique, 365 jours par défaut).
- `GDPR_RETENTION_EXTRA_SEC` : durée de conservation supplémentaire des sessions après expiration.

Les identifiants UniFi (`UNIFI_URL`/`UNIFI_USER`/`UNIFI_PASS`) sont chiffrés en base avec la clé
maître au premier démarrage : les variables d'environnement ne sont requises qu'une fois.

Supervision : `GET :8081/healthz` (statut global, base de données, état du contrôleur UniFi,
profondeur de la file d'attente — 503 si la base est injoignable), `GET :8081/metrics`
(format Prometheus) et `GET :8081/version`. Consultez [docs/OPERATIONS.md](docs/OPERATIONS.md)
(sauvegarde SQLite/PostgreSQL, rotation de clé, syslog) et [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Configuration côté UniFi

1. Dans **Settings > Insights / Hotspot Manager > Landing Page**, active **External Portal Server**.
2. Renseigne l'adresse IP ou le nom de domaine de ton serveur (exposé via reverse proxy sur `:8080`).
3. Crée un compte administrateur local dédié sur ton contrôleur UniFi (droits *Hotspot Operator* ou *Admin* réseau) et renseigne `UNIFI_URL`, `UNIFI_USER` et `UNIFI_PASS`.

## CI locale

Un script permet de lancer localement les tests unitaires Rust, Gitleaks, Trivy et l'audit d'accessibilité `pa11y` :

```bash
./scripts/ci-local.sh
```

## Licence

Ce projet est distribué sous licence **[AGPL-3.0](LICENSE)**. Toute utilisation, modification ou
redistribution doit respecter les termes de cette licence (le code source des versions modifiées
et hébergées en réseau doit être partagé). Pour intégrer BoWiz Portail dans un produit propriétaire
sans libérer votre code, contactez-nous pour obtenir une **licence commerciale**.
