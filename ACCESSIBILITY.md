# Déclaration d'accessibilité

**BoWiz Portail** vise la conformité aux standards **WCAG 2.1 niveau AA** et **RGAA** afin que l'accès au Wi-Fi invité soit utilisable par tous, y compris avec des technologies d'assistance (lecteurs d'écran, navigation au clavier).

## Mesures mises en place

- **Structure sémantique** : utilisation des balises HTML5 appropriées (`<main>`, `<footer>`, hiérarchie des titres, attribut `lang="fr"`).
- **Formulaires accessibles** : chaque champ est explicitement associé à son `<label for="...">`. Les messages d'erreur utilisent `role="alert"` et `aria-live="polite"`.
- **Contrastes vérifiés** : tous les couples texte/arrière-plan des thèmes **BoWiz**, **Clair** et **Sombre** respectent un ratio de contraste minimum de **4.5:1** (ex. bouton émeraude `#047857` sur texte blanc).
- **Navigation au clavier** : focus visible renforcé (`:focus-visible`) sur les champs et boutons.
- **Compatibilité portails captifs** : HTML/CSS pur sans JavaScript requis, fonctionnel sur les mini-navigateurs captifs (iOS CNA, Android CaptivePortalLogin) et les lecteurs d'écran.

## Vérification automatisée

L'accessibilité du portail est testée automatiquement à chaque commit et release dans la CI (locale et GitHub Actions) via **Pa11y** avec le standard `WCAG2AA`.

## Retour et contact

Si tu rencontres un défaut d'accessibilité empêchant l'utilisation du portail ou de l'interface d'administration, merci d'ouvrir une issue sur [GitHub](https://github.com/boris22100/portail/issues) en précisant le navigateur, le système ou l'outil d'assistance utilisé.
