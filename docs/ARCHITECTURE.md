# Architecture

## Vue d'ensemble

BoWiz Portail est un serveur de portail captif externe pour contrôleurs UniFi, écrit en Rust
(axum + Tokio), packagé en binaire statique musl dans une image `FROM scratch`.

```
┌─────────────┐     :8080      ┌──────────────────────────────┐
│ Invité Wi-Fi │ ─────────────► │ portail (router public)      │
└─────────────┘                 │  /guest/s/{site}/            │
                                │  /guest/s/{site}/authorize   │
                                └──────────────┬───────────────┘
                                               │ CaptiveDriver (trait)
                                               ▼
                                ┌──────────────────────────────┐
                                │ UnifiDriver (reqwest+rustls) │──► Contrôleur UniFi
                                └──────────────────────────────┘

┌─────────────┐     :8081      ┌──────────────────────────────┐
│ Administrateur│ ───────────► │ admin (router privé)         │
└─────────────┘                 │  /login /logout /            │
                                │  /vouchers /sessions         │
                                │  /privacy /audit             │
                                │  /metrics /version           │
                                └──────────────┬───────────────┘
                                               │
                                               ▼
                                    SQLite (WAL) : settings,
                                    vouchers, sessions, audit_log
```

Les deux listeners sont indépendants : le portail invité peut être exposé (derrière un
reverse proxy HTTPS), l'administration doit rester sur un réseau privé ou VPN.

## Modules

| Module | Rôle |
| :--- | :--- |
| `portal` | Pages et flux d'authentification invité (mot de passe, vouchers), validation MAC, consentement RGPD, redirection contrôlée par `ALLOWED_REDIRECT_HOSTS` |
| `admin` | Interface d'administration : sessions cookie `HttpOnly/SameSite=Strict` avec CSRF, CRUD vouchers, révocation de sessions, RGPD (recherche/export/effacement), journal d'audit, métriques |
| `drivers` | Trait `CaptiveDriver` (`authorize`, `revoke`) et implémentation UniFi. **Point d'extension pour d'autres constructeurs** (Omada, Meraki…) : implémenter le trait et instancier le driver au démarrage |
| `crypto` | Argon2id (mots de passe), SHA-256 + pepper (vouchers), AES-256-GCM (secrets au repos), comparaisons constant-time, calcul de contraste WCAG |
| `db` | SQLite (WAL, migrations sqlx), purge de fond RGPD (sessions + audit) |
| `ratelimit` | Fenêtre glissante en mémoire, par IP (portail et admin) |
| `audit` | Journalisation : table `audit_log`, logs JSON (`target: audit`), syslog UDP optionnel |
| `metrics` | Compteurs atomiques exposés en format Prometheus |
| `config` | Lecture de l'environnement, fail-fast sur les secrets faibles ou absents |

## Flux d'authentification invité

1. Le contrôleur UniFi redirige l'invité vers `/guest/s/{site}/` avec `id` (MAC) et `url`.
2. L'invité saisit un code (voucher ou mot de passe partagé) et consent au RGPD.
3. `POST /guest/s/{site}/authorize` :
   - rate limit par IP (10/min) ;
   - validation consentement + format MAC ;
   - réclamation **atomique** du voucher (`UPDATE ... WHERE used_count < max_devices`) ou
     vérification Argon2id du mot de passe ;
   - appel du driver (`authorize-guest` côté contrôleur) ;
   - persistance de la session (MAC, AP, site, méthode, expiration, consentement) ;
   - redirection uniquement vers un hôte de `ALLOWED_REDIRECT_HOSTS`.

## Décisions de sécurité

- **Fail-fast** au démarrage : aucun secret par défaut, `ADMIN_PASSWORD` obligatoire.
- **Sessions admin** en mémoire (TTL 8 h, CSRF synchronisé) ; login protégé par double-submit
  CSRF + rate limiting ; identifiants comparés en temps constant.
- **Secrets UniFi** chiffrés AES-256-GCM avec la clé maître au premier démarrage, lus
  déchiffrés ensuite depuis la base.
- **Traçabilité** : toutes les actions d'administration sont journalisées (base + logs JSON +
  syslog optionnel), avec rétention configurée.
- **Chaîne CI** : Gitleaks, cargo audit, Trivy (code + image, 0 CVE HIGH/CRITICAL), SBOM
  CycloneDX, signature keyless cosign de l'image publiée, actions GitHub épinglées par SHA.
