# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.
Le format est basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), et ce projet suit le [Versioning Sémantique](https://semver.org/lang/fr/).

## [0.7.4] - 2026-12-18

### Ajouté
- **TLS natif sur les serveurs portail et admin** : nouvelles variables `PORTAL_TLS_CERT`/`PORTAL_TLS_KEY` et `ADMIN_TLS_CERT`/`ADMIN_TLS_KEY` (fichiers PEM, certificat + clé). Utile derrière un reverse proxy exigeant un amont HTTPS (Pangolin avec « Activer TLS », Traefik, Caddy, Nginx…) : le proxy parle alors en `https://` vers le conteneur, avec un certificat auto-signé dont le SNI correspond au domaine public (accepté par le défaut `insecureSkipVerify` de Pangolin) ou un certificat réel si disponible.
- **Healthcheck compatible TLS** : quand l'admin est servi en TLS, la vérification `/healthz` interne (image `FROM scratch`, code synchrone) passe en TLS avec un client interne n'appliquant aucune validation de certificat (auto-connexion loopback uniquement).
- **Écoute tolérante** : un handshake TLS échoué (sonde, scan de port, client non TLS) est journalisé puis ignoré au lieu d'arrêter le serveur.
- **Fail-fast** : un certificat sans sa clé (ou l'inverse) est rejeté au démarrage (`PORTAL_TLS_CERT` et `PORTAL_TLS_KEY` doivent être définis ensemble, idem pour `ADMIN_*`).

### Notes
- Sans ces variables, le comportement est inchangé (HTTP en clair) : aucune migration requise.
- L'adresse IP cliente reste correcte en TLS : `ConnectInfo` est alimenté par l'adresse réelle du pair (rate limiting, audit et journalisation inchangés).

## [0.7.3] - 2026-12-17

### Ajouté
- **Newsletter consentie** (opt-in) : sur le portail invité, un champ **e-mail facultatif** et une **case de consentement** (libellé configurable) apparaissent si la fonction est activée — sans case cochée, rien n'est enregistré, et un e-mail seul n'est jamais stocké.
- **Chiffrement au repos** : les e-mails sont chiffrés **AES-256-GCM** avec la clé maître. **Minimisation RGPD** : aucun lien avec la MAC ou la session (table dédiée : e-mail chiffré, date de consentement, version, site) ; un nouvel enregistrement du même e-mail met simplement à jour la date de consentement (pas de doublon).
- **Page admin « Newsletter »** (administrateurs uniquement) : activation, libellé, **durée de conservation réglable** (1 à 3650 jours, **365 par défaut**), liste paginée des inscrits, **export CSV** (`email,date_consentement,site`, dates ISO 8601 UTC, protection anti-injection de formules) et **suppression individuelle** (droit à l'effacement). L'export et les suppressions sont journalisés dans l'audit **sans e-mail en clair**.
- **Purge automatique** : les consentements expirent au terme de la durée de conservation (tâche RGPD existante, toutes les 5 minutes).

## [0.7.2] - 2026-12-17

### Ajouté
- **Filtre de période sur le tableau de bord** : le graphique « Activité des connexions » accepte trois périodes — **24 heures** (créneaux horaires), **7 jours** (par défaut) et **30 jours** (par jour) — via un formulaire sans JavaScript (valeur invalide : retour au 7 jours).
- **Ventilation par méthode d'authentification** : les barres du graphique sont empilées par méthode (bon/voucher, mot de passe, autre) avec **légende colorée**, complétées par un **tableau « Répartition par méthode d'authentification »** (compteurs exacts sur la période sélectionnée).
- Aucune donnée nouvelle collectée : les ventilations proviennent de la colonne `auth_method` déjà enregistrée (compatible SQLite et PostgreSQL).

## [0.7.1] - 2026-12-17

### Ajouté
- **Tableau de bord enrichi (façon AdGuard Home)** :
  - nouvelle carte **« Connexions (24 h) »** aux côtés des statistiques existantes ;
  - **graphique « Activité des connexions »** : nombre de connexions par jour sur les 7 derniers jours, en barres CSS pures (sans JavaScript, compatible avec la CSP stricte), heures UTC ;
  - **tableau « Top clients »** : les 10 appareils ayant cumulé le plus de connexions, avec la date de leur dernière connexion (format français, UTC).
- Les données proviennent directement de la table `sessions` (aucune nouvelle donnée collectée, compatible SQLite et PostgreSQL) ; un résumé textuel du graphique est fourni aux lecteurs d'écran.

## [0.7.0] - 2026-12-17

### Ajouté
- **Gestion des constructeurs depuis l'administration** (nouvelle page « Constructeur », réservée aux administrateurs) : choix du constructeur (UniFi, Omada, Meraki, Mist, Aruba, Catalyst 9800, Huawei ou DRY-RUN) et de tous ses champs, sans toucher au docker compose. Les secrets (mots de passe API, clés Meraki/Mist, secrets RADIUS et Huawei) sont **chiffrés AES-256-GCM** avec la clé maître avant stockage en base, jamais réaffichés (masqués, vide = valeur conservée). Les variables d'environnement restent supportées : la valeur enregistrée en base est prioritaire (un avertissement est journalisé en cas de divergence). L'application des changements requiert un redémarrage du conteneur (mentionné dans la page). Événement d'audit `driver_updated` (sans valeurs secrètes).
- **Icône et logo du produit** : symbole Wi-Fi public sobre (SVG, arcs émeraude sur tuile sombre) — `assets/logo.svg`, favicon `/favicon.svg` servi par le portail et l'administration, glyphe dans la navigation.

### Modifié
- **Thème de l'administration réglable** : nouvelle section « Apparence de l'administration » — Automatique (suit le système, par défaut), Sombre ou Clair ; appliqué à toutes les pages d'administration.
- **Thème « Portail » retiré** : le portail invité propose désormais les thèmes Clair et Sombre (les installations ayant enregistré l'ancien thème « portail » basculent sur Sombre). La validation du contraste de la couleur principale s'applique aux deux thèmes.

## [0.6.0] - 2026-12-17

### Modifié
- **Interface d'administration repensée** (inspirée des tableaux de bord type AdGuard Home) :
  - navigation principale en **barre latérale** sur grand écran (≥ 1000 px) et en **barre supérieure défilable** sur mobile, avec marque « Portail Wi-Fi » et bouton **Déconnexion** directement dans la navigation (l'ancienne section « Session » du tableau de bord disparaît) ;
  - **cartes de statistiques en grille** sur le tableau de bord : sessions invités actives, vouchers actifs, état du contrôleur (OK / DRY-RUN / autorisations en attente) ;
  - tableaux avec en-têtes différenciés, cartes et sections unifiées, thème sombre par défaut et thème clair automatique conservés.

### Accessibilité (WCAG 2.1 AA)
- Lien d'évitement « Aller au contenu principal » en tête de chaque page.
- `aria-current="page"` sur l'entrée de navigation de la page courante.
- Contour de focus visible renforcé (`:focus-visible`) sur tous les éléments interactifs.
- Repère `nav` nommé (`aria-label="Navigation principale"`), indicateur d'état du contrôleur non porté par la seule couleur.
- Contrastes vérifiés ≥ 4.5:1 (texte) dans les deux thèmes, y compris liens, boutons, entrée de navigation active et libellés secondaires.

## [0.5.2] - 2026-12-17

### Corrigé
- **Enregistrement des réglages depuis le tableau de bord** : les deux formulaires « Personnalisation & Mot de passe invité » et « Page d'accueil connecté & Infos établissement » postaient vers le même point de terminaison `/settings`, qui exigeait tous les champs — changer le thème (ou enregistrer uniquement la personnalisation) échouait avec « Failed to deserialize form body: missing field `landing_site_url` ». Chaque formulaire poste désormais vers son propre point de terminaison (`/settings` et `/settings/landing`), chacun validant et enregistrant ses propres champs.

### Modifié
- **Interface d'administration élargie** : largeur maximale portée de 760 à 1100 px (tableaux et formulaires profitent des grands écrans), marges réduites sur petits écrans, sections plus aérées à partir de 900 px.

## [0.5.1] - 2026-12-16

### Corrigé
Correctifs issus de l'audit de sécurité post-livraison 0.5.0 — les drivers Aruba, Catalyst 9800 et Huawei étaient **non fonctionnels de bout en bout** :

- **RADIUS** : l'authenticateur de requête Access-Request est aléatoire côté NAS (RFC 2865 §3) et ne peut pas être revérifié par le serveur — la vérification MD5 rejetait **toutes** les requêtes des NAS légitimes. L'authentification du secret passe désormais par l'authenticateur de **réponse** (déjà conforme) ; test unitaire avec authenticateur de réponse vérifié.
- **RADIUS** : la longueur d'attribut de la réponse omettait les 2 octets d'en-tête TLV (RFC 2865 §5) — les NAS réels décodaient `Session-Timeout` de façon erronée. Corrigé et couvert par un décodage TLV strict dans les tests.
- **Handoff (Aruba, Catalyst 9800, Huawei)** : la session n'était **jamais persistée** (insertion placée après un `return` précoce) — le serveur RADIUS n'aurait jamais trouvé la session du client. L'insertion a lieu désormais avant l'écran de handoff.
- **Handoff (Aruba, Catalyst 9800)** : la CSP `form-action 'self'` du portail **bloquait la soumission** du formulaire vers le contrôleur/AP. La page de handoff ajuste `form-action` à l'hôte cible (le reste de la politique est inchangé).
- **MAC client** : seuls les formats `xx:xx:xx:xx:xx:xx` étaient acceptés — les redirections Aruba/Catalyst/Huawei envoient souvent `AA-BB-CC-DD-EE-FF` ou `AABBCCDDEEFF` (« Adresse MAC client invalide »). Tous les formats hexadécimaux à 12 chiffres sont acceptés et **normalisés en `aa:bb:cc:dd:ee:ff`** partout (sessions, drivers, RADIUS) — plus de divergence de casse entre session et requête RADIUS.
- **Route Mist `POST /guest/s/{site}/login`** : exigeait le champ `code` (absent du formulaire Mist) → HTTP 422 sur toutes les redirections Mist. Formulaire dédié sans champ `code`, plafonné et **rate limité** comme le portail ; l'URL d'origine (`redirect_url`) est transmise au driver (le JWT Mist pointe désormais vers la page demandée par l'invité).

### Ajouté
- **driver_type dynamique** : les sessions enregistrent le constructeur réel (`aruba`, `catalyst`…) au lieu de `'unifi'` en dur.
- **Handoff bilingue** : l'écran « Terminer la connexion » suit la langue du portail (`fr`/`en`, `PORTAL_LANGS`) au lieu d'être figé en français.
- **Paramètres constructeurs plafonnés** : 24 paramètres max, 256 caractères par clé/valeur (anti-abus de la file de reprise et des champs cachés).
- **RADIUS** : plafond de 64 réponses concurrently (au-delà, les paquets sont abandonnés — les NAS retransmettent) ; échange UDP Huawei déplacé hors du runtime async (`spawn_blocking`).
- **Tests** : RADIUS accept/reject/authenticateur de réponse avec sessions réelles en base, handoff Aruba d'intégration (session + CSP), POST Mist sans `code`, formats MAC constructeurs, plafonds des extras.

## [0.5.0] - 2026-12-16

### Ajouté
- **Support multi-constructeurs** : le portail pilote désormais, en plus d'UniFi :
  - **TP-Link Omada** (API Hotspot v2, compte opérateur Hotspot) — variables `OMADA_*` ;
  - **Cisco Meraki** (autorisation splash par API dashboard) — variables `MERAKI_*` ;
  - **Cisco Catalyst 9800** (WebAuth externe + serveur RADIUS intégré) ;
  - **HPE Aruba** (portail externe « RADIUS Server » + serveur RADIUS intégré) ;
  - **HPE Juniper Mist** (portail externe signé JWT HS256) — variables `MIST_*` ;
  - **Huawei** (protocole Portal V2 UDP vers l'AC + serveur RADIUS intégré) — variables `HUAWEI_*`.
  - Sélection par la variable `DRIVER` (`unifi`, `omada`, `meraki`, `mist`, `aruba`, `catalyst`, `huawei`, `none` — détection automatique d'UniFi à défaut).
- **Serveur RADIUS intégré** (RFC 2865, PAP, UDP 1812 par défaut) : pour les constructeurs qui valident l'authentification côté NAS (Aruba, Catalyst 9800, Huawei), le portail accepte les MAC disposant d'une session active — le code d'accès ne transite jamais par le RADIUS et un voucher ne peut pas être revendiqué depuis le réseau. Variables `RADIUS_SECRET` et `RADIUS_LISTEN`.
- **Handoff navigateur** : pour Mist (redirection signée) et Catalyst 9800 / Aruba (formulaire vers le contrôleur ou l'AP), la dernière étape de connexion s'effectue dans le navigateur du client, avec un bouton unique sans JavaScript (compatible CSP stricte).
- **Compatibilité des redirections constructeurs** : les paramètres `client_mac`/`mac`/`id`, `ap_mac`/`apMac`/`ap`, `redirect`/`redirectUrl`/`orig_url`/`url` et les paramètres additionnels (clientIp, ssidName, radioId, switch_url…) sont reconnus et transmis aux drivers ; Mist peut poster sa redirection en formulaire sur `/guest/s/{site}/login`.
- **File de reprise étendue** : les paramètres constructeurs sont conservés dans la file des autorisations en attente (migration `0008_pending_extras`) et rejoués à l'identique après interruption du contrôleur.

### Notes de déploiement
- Les protocoles **Huawei Portal V2**, **Mist** (JWT) et **Catalyst 9800** (EWA) sont implémentés d'après la documentation publique des constructeurs : **à valider sur matériel réel** avant mise en production.
- `DRIVER=aruba|catalyst|huawei` exige `RADIUS_SECRET` : le serveur RADIUS intégré démarre automatiquement.

## [0.4.0] - 2026-12-16

### Ajouté
- **Écran de choix après connexion** (optionnel, activable dans les réglages) : après l'authentification, l'invité voit une page « Vous êtes connecté » proposant **Continuer sur Internet** (URL d'origine si autorisée), **le site de l'établissement** (URL et libellé configurables) et **Informations & activités**. Désactivé par défaut : comportement inchangé (redirection directe).
- **Page « Informations & activités »** (`/guest/s/{site}/info`, français) : titre, texte de présentation, **images par URL** (hébergées par l'établissement, 10 max) et **liens utiles** (10 max — vidéos et musiques en liens externes, pas d'upload ni de tiers embarqué). Désactivable (404).
- Nouvelle section « Page d'accueil connecté & Infos établissement » dans les réglages de l'administration, avec validation serveur (URL http/https, 10 entrées max, libellés ≤ 100, URL ≤ 500 caractères).

### Sécurité
- CSP du portail : `img-src https:` ajouté (nécessaire aux images configurées de la page d'informations) ; le reste de la politique est inchangé et l'administration n'est pas concernée.

## [0.3.0] - 2026-12-16

### Renommé
- Le projet s'appelle désormais **Portail** (anciennement « BoWiz Portail ») : titres de l'interface, pied de page du portail, émetteur TOTP, endpoint `/version`, documentation.
- En-tête de webhook `X-BoWiz-Event` renommé en `X-Portail-Event`.
- Thème du portail « BoWiz » renommé **Portail** (clé `portail`) ; les réglages existants stockant l'ancienne clé `bowiz` restent lus sans intervention.

## [0.2.0] - 2026-12-15

### Sécurité
- **Correctifs de l'audit post-livraison** :
  - le rate limiting et le flag `Secure` des cookies ne lisent plus `X-Forwarded-For`/`X-Forwarded-Proto` sans confiance explicite : nouvelles variables `TRUST_PROXY_HEADERS` (défaut `false`) et `FORCE_SECURE_COOKIES` — sans proxy de confiance déclaré, l'IP socket fait foi et le contournement du rate limiting par en-têtes forgés est impossible ;
  - validation du nom de site UniFi (`[a-z0-9-]`) avant tout appel au contrôleur (fin de la manipulation de chemin via l'URL du portail) ;
  - `ADMIN_USER` validé au démarrage (fail-fast) et encodé dans l'URI `otpauth://` ; URI échappé dans la page 2FA ;
  - anti-rejeu du code TOTP (migration `0006_totp_last_used`) : un code validé ne peut plus resservir dans sa fenêtre de 30 s ;
  - export CSV neutralisé contre l'injection de formule (`=`, `+`, `-`, `@`) ;
  - mot de passe invité : 12 caractères minimum ; durées de voucher plafonnées à 30 jours et 1000 appareils ; longueur maximale des réglages du portail ;
  - `Cache-Control: no-store` sur toutes les pages d'administration.

### Corrigé
- **`get_setting` sur PostgreSQL** : requête restée sans traduction de placeholder — les réglages (titre, mention RGPD, thème, mot de passe invité) retombaient silencieusement sur leurs défauts et l'authentification par mot de passe invité était inopérante en mode PostgreSQL. Le smoke CI couvre désormais la page portail et la réclamation d'un voucher.
- **Piste d'audit** : les actions (logout, vouchers, révocation, RGPD, réglages) sont attribuées au compte connecté et non plus au compte d'amorçage.
- **RBAC cohérent** : l'observateur accède au tableau de bord et gère sa propre 2FA (page `/users` restreinte à « Mon compte ») ; seuls les administrateurs voient la liste des comptes et l'ajout.
- **Quota en mode dégradé** : l'échec du contrôleur ne consomme plus l'appareil du voucher (décrément à la mise en file, autorisation rejeuée ensuite).
- **File de reprise multi-réplicas** : revendication atomique des autorisations en attente (`claimed_at`, migration `0007_pending_claimed`, `FOR UPDATE SKIP LOCKED` sur PostgreSQL) — plus de rejeux ni de webhooks en double.
- **Healthcheck Docker** : vérifie désormais `/healthz` (base de données incluse) et non plus un simple connect TCP.

### Sécurité
- **Comptes admin multiples avec rôles et 2FA TOTP** : création/suppression de comptes (rôles `admin` et `observateur` — l'observateur est en lecture seule), activation de la double authentification TOTP (RFC 6238, QR code otpauth://) depuis `/users`, secret chiffré AES-256-GCM en base. Un mot de passe passe obligatoire au premier démarrage (bootstrap).
- **Rotation des sessions admin** : tout changement de mot de passe, activation/désactivation TOTP ou suppression de compte révoque immédiatement toutes les sessions de l'utilisateur concerné.
- **Syslog RFC 5424 avec TCP et TLS** : `SYSLOG_PROTO` (`udp`/`tcp`), `SYSLOG_FORMAT` (`rfc3164`/`rfc5424`), `SYSLOG_TLS` (rustls, encadrement octet-counting RFC 6587). Tous les événements d'audit sont transférés.
- **Rétention du journal d'audit** : purge automatique des événements au-delà de `AUDIT_RETENTION_DAYS` (365 jours par défaut) — les IP et acteurs audités ne sont plus conservés indéfiniment.
- **Secrets UniFi chiffrés au repos** : `UNIFI_URL`/`UNIFI_USER`/`UNIFI_PASS` sont chiffrés en base (AES-256-GCM, clé maître) au premier démarrage, puis lus déchiffrés depuis la base ; les fonctions de chiffrement ne sont plus du code mort.
- **Supply chain CI** : actions GitHub épinglées par SHA, `cargo audit` (dépendances vulnérables), SBOM CycloneDX, signature keyless cosign de l'image publiée, `cargo test --locked` strict (suppression du fallback).

### Sécurité (dépendances)
- **sqlx 0.8 → 0.9.1** : corrige **RUSTSEC-2026-0459 / CVE-2026-119375** (`libsqlite3-sys` embarquait SQLite < 3.54.0, exposition mémoire via WAL forgé) — `libsqlite3-sys` 0.40.0 embarque SQLite corrigé.
- **Lockfile nettoyé** : suppression de l'entrée orpheline `rsa 0.9.10` visée par **RUSTSEC-2023-0071** (Marvin Attack) — aucune dépendance réelle.

### Ajouté
- **Option PostgreSQL** : `DB_BACKEND=postgres` + `DATABASE_URL` (migrations dédiées `migrations/postgres/`, pool `AnyPool`), SQLite reste le défaut. Lève la limite mono-instance (sessions, rate limiting et file d'attente partagés entre réplicas). Smoke CI sur PostgreSQL 16.
- **Mode dégradé UniFi avec file de reprise** : si le contrôleur est injoignable, les autorisations sont mises en file (`pending_authorizations`) et rejouées automatiquement toutes les 30 s ; le portail affiche un message dégradé, l'état du contrôleur est visible dans l'admin et sur `/healthz`.
- **Webhooks d'alerte** (`WEBHOOK_URL`/`WEBHOOK_TOKEN`) : erreur driver, voucher épuisé (throttle 5 min), rafale d'échecs de connexion admin.
- **Endpoint `GET :8081/healthz`** : statut global (`ok`/`degraded`/`error`), base de données, état du contrôleur UniFi et profondeur de la file d'attente ; 503 si la base est injoignable.
- **`SECURITY.md`** : politique de divulgation responsable (contact, délais, coordination).
- **Exercice de restauration automatisé** (`scripts/restore-drill.sh`, job CI) : sauvegarde → perte → restauration → vérification `/healthz` + connexion admin.
- **Page de connexion client bilingue** : `PORTAL_LANGS=fr,en` active le sélecteur de langue sur le portail invité (fr défaut, `?lang=` prioritaire puis `Accept-Language`) ; l'administration reste 100 % française.
- **Persistance des sessions admin et du rate limiting en base** (migration `0003_admin_sessions_rate_limit`) : les sessions d'administration (jeton hashé avec pepper de la clé maître, CSRF, TTL 8 h glissant) et les compteurs de limitation (fenêtre fixe 60 s, incrément atomique `INSERT … ON CONFLICT … RETURNING`) survivent aux redémarrages. Purge automatique des sessions et fenêtres expirées par la tâche de fond existante.
- **Pagination des listes admin** : `/vouchers`, `/sessions` et `/audit` affichent 50 entrées par page (paramètre `?page=N`) avec comptage total et liens précédent/suivant, en lieu et place des anciens plafonds durs à 100 entrées.
- **Métriques Prometheus** (`GET :8081/metrics` : authentifications ok/échec/rate-limit, connexions admin, sessions actives) et endpoint `GET :8081/version`.
- **Tests d'intégration HTTP** : flux complet login → CSRF → création de voucher → autorisation portail, refus sans session, CSRF invalide, consentement et MAC invalides (6 tests).
- **Accessibilité admin audité en CI** : pa11y WCAG 2.1 AA sur `/login`, `/`, `/vouchers`, `/sessions`, `/privacy`, `/audit` avec session authentifiée.
- **Validation du contraste WCAG** de la couleur principale personnalisée (refus < 4.5:1 avec le texte blanc des boutons).
- **Confirmations interstitielles** pour les actions destructives (suppression de voucher, révocation de session, effacement RGPD).
- Pages d'erreur HTML structurées (`lang`, `role=alert`) pour 400/401/403/404/429 de l'admin.
- Documentation : `docs/OPERATIONS.md` (sauvegarde/restauration, rotation de la clé maître, syslog, limites) et `docs/ARCHITECTURE.md`.
- `cargo fmt --check` et `cargo clippy -D warnings` dans la CI.
- Refactoring en lib + bin : ouvre la crate aux tests d'intégration externes.

### Modifié
- Erreurs d'écriture en base désormais journalisées (fin des `let _ =` silencieux sur les persistance critiques).
- Captions de tableaux, hints de format (`aria-describedby`) sur les champs MAC et date d'expiration.
- **Journal d'audit** : table `audit_log`, page `/audit` (100 derniers événements) et journalisation des actions d'administration (connexions réussies/échouées, création/suppression de vouchers, révocation de session, effacement RGPD, changement de réglages). Export optionnel vers un serveur **syslog UDP** via `SYSLOG_HOST` (RFC 3164).
- **Liste des vouchers** (`/vouchers`) : statut (actif / épuisé / expiré), suppression, et **date d'expiration** désormais paramétrable à la création (champ `datetime-local`).
- **Liste des sessions actives** (`/sessions`) avec **révocation immédiate** : suppression de la session en base et `unauthorize-guest` côté contrôleur UniFi (nouvelle colonne `sessions.site`).
- **Limitation de l'open redirect** : les redirections après connexion ne sont acceptées que vers les hôtes de la nouvelle variable `ALLOWED_REDIRECT_HOSTS` (aucune redirection externe si non définie).

### Modifié
- Avertissement au démarrage si `UNIFI_INSECURE_TLS` est activé.
- Client reqwest du driver UniFi : timeout de connexion (5 s) et de requête (15 s).
- Licence **AGPL-3.0** avec option de licence commerciale.
- Authentification administrateur par **session cookie** (`HttpOnly`, `SameSite=Strict`) avec page de connexion, déconnexion et expiration après 8 h d'inactivité (remplace l'authentification HTTP Basic).
- Protection **CSRF** (jeton synchronisé pour les pages authentifiées, double-submit pour la connexion) sur tous les formulaires d'administration.
- **Limitation de débit** : 10 tentatives/minute par IP sur la connexion admin et sur l'autorisation du portail invité.
- Endpoints **RGPD** dans l'administration : recherche par adresse MAC, export CSV (portabilité) et effacement (droit à l'oubli, art. 17).

### Modifié
- **Fail-fast** au démarrage : `ADMIN_PASSWORD` est obligatoire, doit faire au moins 12 caractères et ne peut plus correspondre à un mot de passe par défaut connu (aucune valeur par défaut dans le binaire).
- Les vouchers passent à **64 bits d'entropie** (format `XXXX-XXXX-XXXX-XXXX`).
- La réclamation d'un voucher est désormais **atomique** (`UPDATE ... WHERE used_count < max_devices`) : le quota d'appareils ne peut plus être dépassé en cas de connexions simultanées.

### Sécurité
- Comparaison des identifiants admin en temps constant (`src/crypto.rs`).
- Les anciens vouchers au format court restent acceptés (leur valeur de hachage est inchangée).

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
