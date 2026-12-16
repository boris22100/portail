# Guide d'exploitation (Operations)

Ce document couvre les opérations courantes : sauvegarde/restauration, rotation de la clé
maître, collecte des journaux d'audit et variables de configuration.

## Variables de configuration

| Variable | Défaut | Rôle |
| :--- | :--- | :--- |
| `ADMIN_USER` | `admin` | Identifiant de l'interface d'administration |
| `ADMIN_PASSWORD` | — (obligatoire) | Mot de passe admin (≥ 12 caractères, valeurs par défaut refusées) |
| `MASTER_KEY_FILE` | `secrets/master.key` | Clé maître hex 32 octets (pepper vouchers + chiffrement au repos) |
| `DB_PATH` | `data/portal.db` | Base SQLite (WAL) — ignoré si `DB_BACKEND=postgres` |
| `DB_BACKEND` | `sqlite` | Backend de base de données : `sqlite` ou `postgres` |
| `DATABASE_URL` | — | URL PostgreSQL (`postgresql://utilisateur:motdepasse@hôte:5432/portail`), obligatoire si `DB_BACKEND=postgres` |
| `PORTAL_LISTEN` | `0.0.0.0:8080` | Écoute du portail invité |
| `ADMIN_LISTEN` | `0.0.0.0:8081` | Écoute de l'administration (réseau privé / VPN uniquement) |
| `ALLOWED_REDIRECT_HOSTS` | — | Liste d'hôtes autorisés pour la redirection post-connexion (aucune redirection externe si vide) |
| `TRUST_PROXY_HEADERS` | `false` | ⚠️ À activer **uniquement** derrière un reverse proxy de confiance : lit alors `X-Forwarded-For` (IP du rate limiting et de l'audit) et `X-Forwarded-Proto` (flag `Secure` des cookies). Sinon l'adresse socket fait foi et les en-têtes forgés sont ignorés |
| `FORCE_SECURE_COOKIES` | `false` | Force le flag `Secure` des cookies (utile si le proxy ne transmet pas `X-Forwarded-Proto: https`) |
| `SYSLOG_HOST` | — | `hôte:port` d'un collecteur syslog UDP (RFC 3164) pour les événements d'audit |
| `GDPR_RETENTION_EXTRA_SEC` | `3600` | Conservation supplémentaire des sessions après expiration |
| `AUDIT_RETENTION_DAYS` | `365` | Rétention du journal d'audit (purge automatique) |
| `UNIFI_URL` / `UNIFI_USER` / `UNIFI_PASS` | — | Contrôleur UniFi. Premier démarrage : les variables chiffrées sont persistées en base ; ensuite la base suffit (supprimez les variables pour n'utiliser que la base) |
| `UNIFI_IS_OS` | `true` | Contrôleur UniFi OS (`/api/auth/login`) ou classique |
| `UNIFI_INSECURE_TLS` | `false` | ⚠️ Désactive la validation TLS du contrôleur (WARN au démarrage) |
| `DRIVER` | auto | Constructeur actif : `unifi` (défaut si les variables UniFi sont présentes, sinon `none`), `omada`, `meraki`, `mist`, `aruba`, `catalyst`, `huawei`, `none` (mode DRY-RUN) |
| `OMADA_URL` / `OMADA_CONTROLLER_ID` | — | TP-Link Omada : URL du contrôleur (ex. `https://omada.exemple.fr`) et identifiant OMADAC |
| `OMADA_OPERATOR_NAME` / `OMADA_OPERATOR_PASSWORD` | — | TP-Link Omada : compte opérateur Hotspot dédié au portail |
| `OMADA_INSECURE_TLS` | `false` | ⚠️ Désactive la validation TLS du contrôleur Omada (WARN au démarrage) |
| `MERAKI_API_KEY` / `MERAKI_NETWORK_ID` | — | Cisco Meraki : clé API du dashboard et identifiant du réseau |
| `MERAKI_SSID_NUMBER` | — | Cisco Meraki : numéro du SSID invité (0 à 14), splash « click-through » requis |
| `MERAKI_BASE_URL` | `https://api.meraki.com/api/v1` | Cisco Meraki : URL de l'API dashboard (shift régional possible) |
| `MIST_API_SECRET` / `MIST_WLAN_ID` | — | HPE Juniper Mist : secret du portail externe du WLAN invité et identifiant du WLAN |
| `MIST_PORTAL_URL` | `https://portal.mist.com` | HPE Juniper Mist : URL du portail d'autorisation |
| `ARUBA_AUTH_URL` | `https://securelogin.arubanetworks.com/auth/index.html/u` | HPE Aruba : URL du formulaire d'authentification externe |
| `RADIUS_SECRET` | — | Clé partagée du serveur RADIUS intégré (obligatoire pour `aruba`, `catalyst`, `huawei`) |
| `RADIUS_LISTEN` | `0.0.0.0:1812` | Écoute UDP du serveur RADIUS intégré (ouvrez le port depuis les NAS uniquement) |
| `HUAWEI_AC_ENDPOINT` / `HUAWEI_SECRET` | — | Huawei : adresse `ip:port` de l'AC (Portal V2, port 2000 par défaut) et clé partagée Portal |

## Sauvegarde et restauration

### SQLite (défaut)

La base est SQLite en mode WAL. Pour une sauvegarde cohérente à chaud, utilisez le commande
`sqlite3` avec le checkpoint WAL :

```bash
# Sauvegarde cohérente (à chaud)
sqlite3 /data/portal.db ".backup '/backups/portal-$(date +%F).db'"

# Ou, conteneur arrêté, simple copie des trois fichiers
cp /data/portal.db* /backups/
```

**Restauration** : arrêtez le conteneur, remplacez `portal.db` (et supprimez les fichiers
`portal.db-wal` / `portal.db-shm` obsolètes), redémarrez. La clé maître n'est pas nécessaire
pour lire une sauvegarde : elle est requise pour que l'application déchiffre les secrets
UnityFi et vérifie les vouchers — **sauvegardez `secrets/master.key` séparément**.

Plan recommandé : sauvegarde quotidienne de la base + copie hors site de la clé maître,
test de restauration trimestriel.

### PostgreSQL (`DB_BACKEND=postgres`)

Définissez `DB_BACKEND=postgres` et `DATABASE_URL` (ex. `postgresql://portail:motdepasse@postgres:5432/portail`).
Les migrations 0001 à 0005 sont appliquées automatiquement au démarrage (`_sqlx_migrations`).

Sauvegarde cohérente à chaud :

```bash
pg_dump --format=custom --file=/backups/portail.dump "$DATABASE_URL"
```

Restauration :

```bash
pg_restore --clean --if-exists --dbname "$DATABASE_URL" /backups/portail.dump
```

Comme pour SQLite, la clé maître (`secrets/master.key`) reste requise pour déchiffrer les
secrets UniFi et vérifier les vouchers : **sauvegardez-la séparément de la base**.

PostgreSQL lève la limite mono-instance : plusieurs réplicas peuvent partager le même backend
pour les sessions admin, le rate limiting et la file des autorisations en attente.

## Rotation de la clé maître

La clé maître protège les vouchers (SHA-256 + pepper) et chiffre les identifiants UniFi en base.
**La faire tourner invalide tous les vouchers existants.** Procédure :

1. Prévenir les utilisateurs (les vouchers en cours cessent de fonctionner).
2. Désactiver la génération de nouveaux vouchers (fenêtre de maintenance).
3. Générer une nouvelle clé : `head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'`.
4. Remplacer `secrets/master.key`, redémarrer le conteneur.
5. Supprimer les vouchers obsolètes via l'interface (`/vouchers`) et régénérer selon besoin.
6. Les identifiants UniFi chiffrés sont re-chiffrés automatiquement au prochain démarrage
   si `UNIFI_URL`/`UNIFI_USER`/`UNIFI_PASS` sont fournis en variables d'environnement ;
   sinon, ressaisissez-les une fois pour les re-chiffrer avec la nouvelle clé.

## Journaux et audit

- **Logs applicatifs** : JSON structuré sur stdout (filtrable avec `RUST_LOG`), événements
  d'audit avec `target: "audit"`.
- **Syslog** : définir `SYSLOG_HOST` (ex. `syslog.interne:514`) pour dupliquer les événements
  d'audit vers un collecteur (UDP, RFC 3164). Fire-and-forget : un collecteur indisponible
  ne bloque pas le portail, les événements restent en base.
- **Interface** : page `/audit` (100 derniers événements), purge automatique au-delà de
  `AUDIT_RETENTION_DAYS`.

## Métriques et supervision

- `GET :8081/healthz` : statut global (`ok`/`degraded`/`error`), base de données, état du
  contrôleur UniFi, profondeur de la file d'attente. Sans authentification : à n'exposer que sur
  le réseau d'administration (load balancer / orchestrateur).
- `GET :8081/metrics` : exposition Prometheus (tentatives d'authentification ok/échec/rate-limit,
  connexions admin, sessions actives). Sans authentification : réseau d'administration uniquement.
- `GET :8081/version` : version du binaire. Même exposition.
- Healthcheck natif : `/captive-portal healthcheck` (utilisé par le conteneur) : portail joignable
  **et** `/healthz` en 200.

## Limites connues

- **Multi-réplicas horizontal** : les sessions d'administration, les compteurs de rate limiting
  et la file des autorisations en attente sont persistés en base : ils survivent aux
  redémarrages et à la rotation des instances. Pour un déploiement multi-réplicas complet,
  utilisez `DB_BACKEND=postgres` (backend partagé) ; SQLite reste adapté à une instance par
  volume.
- **SQLite** : adapté aux sites d'une taille raisonnable ; pas de haute disponibilité native
  (préférer PostgreSQL pour la HA).
- La MAC du client est fournie par le flux du portail captif UniFi et validée en format, mais
  elle reste spooﬁable par un client malveillant du même réseau (limite inhérente au modèle
  external captive portal).
