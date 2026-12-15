# Déclaration d'accessibilité

**BoWiz Portail** vise la conformité aux standards **WCAG 2.1 niveau AA** et **RGAA** afin que l'accès au Wi-Fi invité soit utilisable par tous, y compris avec des technologies d'assistance (lecteurs d'écran, navigation au clavier).

## Mesures mises en place

- **Structure sémantique** : utilisation des balises HTML5 appropriées (`<main>`, `<footer>`, hiérarchie des titres, attribut `lang` correct sur chaque page — `lang` dynamique sur le portail invité bilingue (français/anglais), `lang="fr"` sur l'administration).
- **Formulaires accessibles** : chaque champ est explicitement associé à son `<label for="...">`. Les messages d'erreur utilisent `role="alert"` et `aria-live="polite"`, et les champs sensibles (adresse MAC, date d'expiration) portent des aides de saisie (`aria-describedby`).
- **Contrastes vérifiés** : tous les couples texte/arrière-plan des thèmes **BoWiz**, **Clair** et **Sombre** respectent un ratio de contraste minimum de **4.5:1** (ex. bouton émeraude `#047857` sur texte blanc). Le contraste de la couleur principale personnalisée est **validé en CI** (refus si < 4.5:1 avec le texte blanc des boutons).
- **Navigation au clavier** : focus visible renforcé (`:focus-visible`) sur les champs et boutons.
- **Confirmations interstitielles** : les actions destructives (suppression de voucher, révocation de session, effacement RGPD) passent par une page de confirmation dédiée plutôt que par une boîte de dialogue inaccessible.
- **Pages d'erreur structurées** : les erreurs 400/401/403/404/429 de l'administration sont des pages HTML complètes avec `lang` et `role="alert"`.
- **Compatibilité portails captifs** : HTML/CSS pur sans JavaScript requis, fonctionnel sur les mini-navigateurs captifs (iOS CNA, Android CaptivePortalLogin) et les lecteurs d'écran.

## Vérification automatisée

L'accessibilité est testée automatiquement à chaque commit et release dans la CI (locale et GitHub Actions) via **Pa11y** avec le standard `WCAG2AA` : le portail invité et **l'ensemble des pages d'administration** (`/login`, `/`, `/vouchers`, `/sessions`, `/privacy`, `/audit`, `/users`) sont audités avec une session authentifiée.

## Retour et contact

Si tu rencontres un défaut d'accessibilité empêchant l'utilisation du portail ou de l'interface d'administration, merci d'ouvrir une issue sur [GitHub](https://github.com/boris22100/portail/issues) en précisant le navigateur, le système ou l'outil d'assistance utilisé.
