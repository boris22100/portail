# Politique de sécurité — BoWiz Portail

## Signaler une vulnérabilité

**Ne créez pas d'issue publique pour une faille de sécurité.**

Utilisez les [signalements privés de GitHub](https://github.com/boris22100/portail/security/advisories/new)
(onglet *Security* → *Report a vulnerability*). Si ce canal est impossible, contactez
le mainteneur par les moyens indiqués sur son profil GitHub.

## Engagements

- **Accusé de réception** sous 72 heures ouvrées.
- **Évaluation et correctif** : les vulnérabilités critiques sont corrigées sous 7 jours,
  les autres sous 30 jours.
- **Crédit** : le chercheur est cité dans les notes de version, sauf demande contraire.
- **Coordination** : publication de l'avis (CVE si applicable) après diffusion du correctif.

## Périmètre

Dans le périmètre : ce dépôt et les images `ghcr.io/boris22100/portail`.
Hors périmètre : le déploiement de démonstration, les dépendances déjà couvertes par
`cargo audit` sans voie d'exploitation réelle, et les rapports automatisés non vérifiés
(scanners génériques) sans preuve d'exploitabilité.

## Versions supportées

| Branche | Support |
|---------|---------|
| Dernière version publiée (tag `v*`) | Correctifs de sécurité |
| `main` | Développement |

Mettez à jour dès qu'un tag sort : les images sont signées (cosign) et accompagnées
d'un SBOM CycloneDX pour la traçabilité.

## Bonnes pratiques de déploiement

- Changez `ADMIN_PASSWORD` (12 caractères minimum, aucune valeur par défaut tolérée).
- Activez la 2FA TOTP sur tous les comptes administrateurs.
- Restez sur HTTPS derrière un reverse proxy ; l'admin ne doit pas être exposé
  directement sur Internet sans protection supplémentaire.
- Définissez `ALLOWED_REDIRECT_HOSTS` explicitement.
- Configurez `WEBHOOK_URL` et `SYSLOG_HOST` pour centraliser la détection.
- Sauvegardez la base et la clé maître séparément (voir `docs/OPERATIONS.md`).
