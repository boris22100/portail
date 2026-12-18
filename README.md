# Portail

<p align="center">
  <img src="assets/logo.svg" alt="Portail Wi-Fi — accès invité sécurisé" width="120">
</p>

[![CI & Docker Release](https://github.com/boris22100/portail/actions/workflows/ci.yml/badge.svg)](https://github.com/boris22100/portail/actions/workflows/ci.yml)

Serveur de **portail captif externe** ultra-léger écrit en **Rust** pour les contrôleurs et points d'accès **UniFi, TP-Link Omada, Cisco Meraki, Cisco Catalyst 9800, HPE Aruba, HPE Juniper Mist et Huawei**. Binaire statique en image Docker `FROM scratch` (`amd64` + `arm64`), **0 CVE système**, administration **100 % française**.

## Fonctionnalités

- **Constructeurs supportés** : UniFi, TP-Link Omada, Cisco Meraki, Cisco Catalyst 9800, HPE Aruba, HPE Juniper Mist, Huawei — configurables **depuis l'administration** (page « Constructeur », secrets chiffrés AES-256-GCM en base) ou par variables d'environnement.
- **Portail invité** personnalisable : titre, couleur, thèmes clair/sombre, page de connexion client bilingue (`fr`/`en`).
- **Administration** : interface sombre/clair (réglable, thème automatique par défaut), navigation type tableau de bord, accessibilité WCAG 2.1 AA.
- **Authentification** : mot de passe partagé (Argon2id) ou bons d'accès (vouchers).
- **Résilience** : file d'attente et rejeu automatique si le contrôleur est injoignable, webhooks d'alerte, **serveur RADIUS intégré** pour les constructeurs qui valident l'accès côté NAS (Aruba, Catalyst 9800, Huawei).
- **TLS natif** : le portail et l'admin peuvent être servis directement en HTTPS (certificat + clé PEM), pour les reverse proxy exigeant un amont chiffré (Pangolin « Activer TLS », Traefik, Caddy…).
- **Accueil personnalisé** : après connexion, écran de choix (Internet / site de l'établissement / infos & activités) et page d'informations configurable — sans upload, images et médias par URL.
- **Newsletter consentie** (opt-in) : e-mail facultatif recueilli sur le portail avec case de consentement explicite, chiffré AES-256-GCM, export CSV et purge automatique (durée réglable).
- **Administration** multi-comptes (`admin` / `observateur`), 2FA TOTP, journal d'audit, outils RGPD.
- **SQLite** (défaut) ou **PostgreSQL** pour le multi-réplicas.
- **RGPD** : zéro dépendance externe, minimisation des données, purge automatique.
- **Accessibilité** : WCAG 2.1 AA vérifié en CI (pa11y).

## Démarrage en 5 minutes

```bash
mkdir -p portail/{data,secrets} && cd portail
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > secrets/master.key
chmod 600 secrets/master.key
sudo chown -R 65532:65532 data secrets/master.key

cat > docker-compose.yml <<'EOF'
services:
  captive-portal:
    image: ghcr.io/boris22100/portail:latest # épinglez la version (ex. :0.2.0) en production
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    ports:
      - "127.0.0.1:8080:8080" # Portail invité (reverse proxy HTTPS)
      - "127.0.0.1:8081:8081" # Administration (réseau privé / VPN)
    volumes:
      - ./data:/data:rw
    environment:
      - ADMIN_USER=admin
      - ADMIN_PASSWORD=Utilisez-Un-Mot-De-Passe-Fort-Ici
      # Constructeur : DRIVER=unifi (défaut), omada, meraki, mist, aruba, catalyst, huawei
      # ou none (mode DRY-RUN). Voir le wiki pour les variables de chaque constructeur.
      # - DRIVER=unifi
      # - UNIFI_URL=https://192.168.1.1
      # - UNIFI_USER=captive-api
      # - UNIFI_PASS=mot_de_passe_api
    healthcheck:
      test: ["CMD", "/captive-portal", "healthcheck"]
      interval: 30s
      timeout: 3s
      retries: 3
EOF

docker compose up -d
```

➡️ **Compose durci complet** (clé maître en secret Docker, PostgreSQL, Syslog) : [Wiki › Installation](https://github.com/boris22100/portail/wiki/Installation).

## Documentation

La documentation complète vit dans la **[wiki](https://github.com/boris22100/portail/wiki)** :

| Page | Contenu |
| :--- | :--- |
| [Installation](https://github.com/boris22100/portail/wiki/Installation) | Déploiement durci, PostgreSQL, mises à jour, healthcheck |
| [Configuration](https://github.com/boris22100/portail/wiki/Configuration) | Toutes les variables d'environnement, réglages, plafonds |
| [Constructeurs](https://github.com/boris22100/portail/wiki/Constructeurs) | Branchement par constructeur : UniFi, Omada, Meraki, Catalyst 9800, Aruba, Mist, Huawei |
| [Sécurité](https://github.com/boris22100/portail/wiki/Securite) | Modèle de menace, contre-mesures, chaîne CI |
| [Exploitation](https://github.com/boris22100/portail/wiki/Exploitation) | Sauvegardes, rotation de clé, supervision, journaux |
| [Accessibilité et RGPD](https://github.com/boris22100/portail/wiki/Accessibilite-et-RGPD) | WCAG 2.1 AA, minimisation, droits des personnes |
| [Développement](https://github.com/boris22100/portail/wiki/Developpement) | Build, tests, CI, structure du code, releases |

Historique des versions : [CHANGELOG](CHANGELOG.md) · Architecture technique : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Licence

Projet sous licence **[AGPL-3.0](LICENSE)**. Pour une intégration dans un produit propriétaire sans libérer votre code, contactez-nous pour une **licence commerciale**.
