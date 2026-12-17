/// Traductions de la page de connexion client (seule page multi-langues du produit).
/// L'administration reste intégralement en français : l'écrire, c'est l'assumer.
/// Les contenus opérateurs (titre, sous-titre, mention RGPD) sont configurés
/// dans l'admin et affichés tels quels, quelle que soit la langue d'interface.
pub const SUPPORTED: &[&str] = &["fr", "en"];

#[derive(Clone, Copy)]
pub struct PortalStrings {
    pub code: &'static str,
    pub html_lang: &'static str,
    pub label_code: &'static str,
    pub submit: &'static str,
    pub footer: &'static str,
    pub err_bad_mac: &'static str,
    pub err_bad_code: &'static str,
    pub err_degraded: &'static str,
    pub err_consent: &'static str,
    pub err_rate_limited_title: &'static str,
    pub err_rate_limited_text: &'static str,
    pub connected_title: &'static str,
    pub connected_text: &'static str,
    pub handoff_text: &'static str,
    pub handoff_button: &'static str,
    pub lang_switcher: &'static str,
    pub newsletter_email_label: &'static str,
    pub newsletter_consent_label: &'static str,
}

pub const FR: PortalStrings = PortalStrings {
    code: "fr",
    html_lang: "fr",
    label_code: "Mot de passe ou Code Bon (Voucher)",
    submit: "Se connecter",
    footer: "Propulsé par Portail",
    err_bad_mac: "Adresse MAC client invalide.",
    err_bad_code: "Code ou mot de passe invalide.",
    err_degraded: "Le contrôleur Wi-Fi est momentanément indisponible : votre connexion est enregistrée et sera activée automatiquement dès son retour.",
    err_consent: "Veuillez accepter la mention de confidentialité pour continuer.",
    err_rate_limited_title: "Trop de tentatives",
    err_rate_limited_text: "Réessayez dans une minute.",
    connected_title: "Connecté !",
    connected_text: "Vous avez maintenant accès à Internet.",
    handoff_text: "Dernière étape : validez pour finaliser votre connexion.",
    handoff_button: "Terminer la connexion",
    lang_switcher: "Langue",
    newsletter_email_label: "E-mail (facultatif)",
    newsletter_consent_label: "Je souhaite recevoir les actualités de l'établissement par e-mail",
};

pub const EN: PortalStrings = PortalStrings {
    code: "en",
    html_lang: "en",
    label_code: "Password or Voucher code",
    submit: "Sign in",
    footer: "Powered by Portail",
    err_bad_mac: "Invalid client MAC address.",
    err_bad_code: "Invalid code or password.",
    err_degraded: "The Wi-Fi controller is temporarily unavailable: your connection has been recorded and will be enabled automatically once it is back.",
    err_consent: "Please accept the privacy notice to continue.",
    err_rate_limited_title: "Too many attempts",
    err_rate_limited_text: "Please try again in a minute.",
    connected_title: "Connected!",
    connected_text: "You now have Internet access.",
    handoff_text: "Last step: confirm to finalise your connection.",
    handoff_button: "Finish connecting",
    lang_switcher: "Language",
    newsletter_email_label: "Email (optional)",
    newsletter_consent_label: "I would like to receive news from the establishment by email",
};

pub fn catalog(code: &str) -> &'static PortalStrings {
    match code {
        "en" => &EN,
        _ => &FR,
    }
}

/// Langues activées via PORTAL_LANGS (séparées par des virgules, "fr" par défaut)
pub fn enabled_langs() -> Vec<&'static str> {
    let raw = std::env::var("PORTAL_LANGS").unwrap_or_else(|_| "fr".into());
    let langs: Vec<&'static str> = raw
        .split(',')
        .map(str::trim)
        .filter_map(|l| SUPPORTED.iter().copied().find(|s| *s == l))
        .collect();
    if langs.is_empty() {
        vec!["fr"]
    } else {
        langs
    }
}

/// Résolution : ?lang= explicite, puis Accept-Language, puis première langue activée
pub fn resolve(
    enabled: &[&'static str],
    query_lang: Option<&str>,
    accept_language: Option<&str>,
) -> &'static str {
    if let Some(q) = query_lang {
        if let Some(found) = enabled.iter().copied().find(|l| *l == q) {
            return found;
        }
    }
    if let Some(accept) = accept_language {
        for part in accept.split(',') {
            let tag = part
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if let Some(found) = enabled
                .iter()
                .copied()
                .find(|l| tag == *l || tag.starts_with(&format!("{l}-")))
            {
                return found;
            }
        }
    }
    enabled.first().copied().unwrap_or("fr")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_prefers_query_param() {
        assert_eq!(resolve(&["fr", "en"], Some("en"), Some("fr")), "en");
    }

    #[test]
    fn test_resolve_accept_language() {
        assert_eq!(resolve(&["fr", "en"], None, Some("en-GB,en;q=0.9")), "en");
        assert_eq!(resolve(&["fr"], None, Some("en-GB")), "fr");
    }

    #[test]
    fn test_resolve_ignores_unknown_lang() {
        assert_eq!(resolve(&["fr"], Some("de"), None), "fr");
    }

    #[test]
    fn test_enabled_langs_default_french_only() {
        std::env::remove_var("PORTAL_LANGS");
        assert_eq!(enabled_langs(), vec!["fr"]);
    }
}
