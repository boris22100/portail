# Politique de sécurité

## Versions supportées

| Version | Supportée |
| :--- | :--- |
| `0.1.x` | Oui |

## Mesures de sécurité intégrées

- **Sûreté mémoire & Zéro dépendance C critique** : développé en Rust, compilé statiquement avec `musl` et `rustls` (sans OpenSSL).
- **Conteneur minimaliste** : image `FROM scratch` (aucun shell, aucun gestionnaire de paquets), exécutée en utilisateur non-root (`65532:65532`), système de fichiers en lecture seule (`read_only: true`), `cap_drop: [ALL]` et `no-new-privileges:true`.
- **Isolation réseau** : le portail invité (`:8080`) et l'interface d'administration (`:8081`) tournent sur deux listeners distincts. L'interface d'administration ne doit jamais être exposée directement sur Internet.
- **Cryptographie** : mots de passe hashés avec **Argon2id**, vouchers protégés par **SHA-256 + clé maître**, chiffrement des secrets au repos en **AES-256-GCM** (clé maître fournie via Docker Secret).
- **En-têtes HTTP stricts** : `Content-Security-Policy` verrouillée (`default-src 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
- **Audit continu** : scan de secrets (**Gitleaks**) et scan de vulnérabilités (**Trivy**) bloquants sur les sévérités `HIGH` et `CRITICAL` à chaque build.

## Signaler une vulnérabilité

Si tu découvres une faille de sécurité, **n'ouvre pas d'issue publique**.

Utilise l'onglet **Security > Advisories > Report a vulnerability** du dépôt GitHub (`boris22100/portail`) pour transmettre un rapport privé avec les étapes de reproduction. Une réponse sera apportée dans les meilleurs délais.
