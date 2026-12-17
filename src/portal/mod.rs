use crate::{
    crypto::{escape_html, hash_voucher, verify_password},
    db::{get_setting, now_ts},
    drivers::{AuthGrant, GuestRequest},
    ratelimit::client_ip,
    AppState,
};
use axum::{
    extract::{ConnectInfo, Form, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use std::{net::SocketAddr, sync::Arc};
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct PortalQuery {
    pub id: Option<String>,
    pub ap: Option<String>,
    pub url: Option<String>,
    /// Alias constructeurs : MAC client (client_mac, mac, id).
    pub client_mac: Option<String>,
    pub mac: Option<String>,
    /// Alias constructeurs : MAC de l'AP / du NAS (ap_mac, apMac).
    pub ap_mac: Option<String>,
    #[serde(rename = "apMac")]
    pub ap_mac_camel: Option<String>,
    /// Alias constructeurs : URL d'origine (redirect, orig_url, redirectUrl, url).
    pub redirect: Option<String>,
    #[serde(rename = "orig_url")]
    pub orig_url: Option<String>,
    #[serde(rename = "redirectUrl")]
    pub redirect_url_q: Option<String>,
    /// Paramètres constructeurs additionnels (clientIp, ssidName, radioId,
    /// switch_url, wlan_id…), transférés tels quels au driver.
    #[serde(flatten)]
    pub extras: std::collections::HashMap<String, String>,
}

#[derive(Deserialize)]
pub struct AuthForm {
    pub client_mac: String,
    pub ap_mac: Option<String>,
    pub redirect_url: Option<String>,
    pub code: String,
    pub consent: Option<String>,
    pub newsletter_email: Option<String>,
    pub newsletter_consent: Option<String>,
    /// Paramètres constructeurs additionnels (champs cachés du formulaire),
    /// transférés tels quels au driver.
    #[serde(flatten)]
    pub extras: std::collections::HashMap<String, String>,
}

/// Formulaire reçu de Mist sur `POST /guest/s/{site}/login` : sans champ
/// `code` (la saisie vient après) ni consentement.
#[derive(Deserialize)]
pub struct RedirectForm {
    pub client_mac: Option<String>,
    pub ap_mac: Option<String>,
    pub redirect_url: Option<String>,
    #[serde(flatten)]
    pub extras: std::collections::HashMap<String, String>,
}

pub const FAVICON_SVG: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="64" height="64" role="img" aria-label="Portail Wi-Fi">
  <rect width="512" height="512" rx="112" fill="#0b0f1a"/>
  <g fill="none" stroke="#34d399" stroke-width="34" stroke-linecap="round">
    <path d="M126 242a182 182 0 0 1 260 0"/>
    <path d="M178 300a110 110 0 0 1 156 0"/>
  </g>
  <circle cx="256" cy="366" r="32" fill="#34d399"/>
</svg>
"##;

pub async fn favicon() -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_SVG,
    )
        .into_response()
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(|| async { (StatusCode::OK, "ok") }))
        .route("/favicon.svg", get(favicon))
        .route("/guest/s/{site}/", get(show_portal))
        .route("/guest/s/{site}", get(show_portal))
        .route("/guest/s/{site}/authorize", post(authorize_guest))
        .route("/guest/s/{site}/login", post(show_portal_post))
        .route("/guest/s/{site}/info", get(show_info))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; img-src 'self' https:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .with_state(state)
}

pub fn is_valid_mac(mac: &str) -> bool {
    let hexonly: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>();
    hexonly.len() == 12 && hexonly.chars().all(|c| c.is_ascii_hexdigit())
}

/// Validation pragmatique d'une adresse e-mail collectée pour la newsletter :
/// un seul « @ », parties locale et domaine non vides, domaine avec point,
/// pas d'espace, 254 caractères maximum (RFC 5321).
pub fn is_valid_email(email: &str) -> bool {
    if email.is_empty() || email.len() > 254 || email.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

pub fn redirect_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..host_end];
    let host = match authority.rsplit_once('@') {
        Some((_, h)) => h,
        None => authority,
    };
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

pub fn is_redirect_allowed(url: &str, allowed_hosts: &[String]) -> bool {
    match redirect_host(url) {
        Some(host) => allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(&host)),
        None => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InfoEntry {
    pub label: String,
    pub url: String,
}

pub fn validate_http_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://")) && redirect_host(url).is_some()
}

pub fn parse_info_entries(raw: &str, max: usize) -> Result<Vec<InfoEntry>, String> {
    let mut out = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if out.len() >= max {
            return Err(format!("{max} entrées maximum."));
        }
        let Some((label, url)) = line.split_once('|') else {
            return Err(
                "Chaque ligne doit respecter le format « Libellé | https://exemple.fr ».".into(),
            );
        };
        let label = label.trim();
        let url = url.trim();
        if label.is_empty() || label.chars().count() > 100 {
            return Err("Chaque libellé doit contenir entre 1 et 100 caractères.".into());
        }
        if url.len() > 500 {
            return Err("Chaque URL est limitée à 500 caractères.".into());
        }
        if !validate_http_url(url) {
            return Err(format!("URL invalide (http ou https attendu) : {url}"));
        }
        out.push(InfoEntry {
            label: label.into(),
            url: url.into(),
        });
    }
    Ok(out)
}

pub fn parse_info_json(raw: &str) -> Vec<InfoEntry> {
    serde_json::from_str(raw).unwrap_or_default()
}

async fn shell_settings(state: &AppState) -> (String, String) {
    let color = escape_html(
        &get_setting(&state.pool, "primary_color")
            .await
            .unwrap_or_else(|| "#1d4ed8".into()),
    );
    let theme = get_setting(&state.pool, "portal_theme")
        .await
        .map(|t| {
            if t == "light" {
                "light".to_string()
            } else {
                "dark".to_string()
            }
        })
        .unwrap_or_else(|| "dark".into());
    (theme, color)
}

async fn shell_page(state: &AppState, page_title: &str, body: &str) -> Html<String> {
    let (theme, color) = shell_settings(state).await;
    let title = escape_html(page_title);
    let vars = theme_css(&theme, &color);
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>{title}</title>
<style>
  {vars}
  *{{box-sizing:border-box}}
  body{{font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1rem}}
  .card{{background:var(--card);border:1px solid var(--border);padding:2rem;border-radius:14px;box-shadow:0 8px 30px rgba(0,0,0,.15);max-width:560px;width:100%}}
  h1{{margin:0 0 .5rem;font-size:1.5rem}}
  p.sub{{color:var(--muted);margin:0 0 1.5rem;font-size:.95rem;line-height:1.4}}
  .actions{{display:flex;flex-direction:column;gap:.75rem}}
  a.btn,button.btn{{display:block;text-align:center;padding:.85rem;border:0;border-radius:8px;background:var(--btn);color:var(--btn-text);font-size:1rem;font-weight:600;cursor:pointer;text-decoration:none}}
  a.btn:focus-visible,button.btn:focus-visible{{outline:3px solid var(--btn);outline-offset:2px}}
  p.intro{{line-height:1.5;font-size:.95rem;white-space:pre-line}}
  figure{{margin:1.25rem 0}}
  figure img{{max-width:100%;height:auto;border-radius:8px;border:1px solid var(--border)}}
  figcaption{{font-size:.85rem;color:var(--muted);margin-top:.35rem}}
  ul.links{{list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:.6rem}}
  footer{{margin-top:1.5rem;font-size:.8rem;color:var(--muted)}}
</style>
</head>
<body>
  <main class="card">
{body}
  </main>
  <footer>Propulsé par Portail</footer>
</body>
</html>"#,
        title = title,
        vars = vars,
        body = body,
    ))
}

async fn render_landing(state: &AppState, site: &str, redir: &str) -> Option<Html<String>> {
    let title = get_setting(&state.pool, "portal_title")
        .await
        .unwrap_or_else(|| "Accès Wi-Fi Invité".into());
    let site_url = get_setting(&state.pool, "landing_site_url")
        .await
        .unwrap_or_default();
    let site_label = get_setting(&state.pool, "landing_site_label")
        .await
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Site de l'établissement".into());
    let info_enabled = get_setting(&state.pool, "info_enabled").await.as_deref() == Some("true");

    let mut buttons = Vec::new();
    if is_redirect_allowed(redir, &state.config.allowed_redirect_hosts) {
        buttons.push(format!(
            "<a class=\"btn\" href=\"{}\" rel=\"noopener\">Continuer sur Internet</a>",
            escape_html(redir)
        ));
    }
    if validate_http_url(&site_url) {
        buttons.push(format!(
            "<a class=\"btn\" href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
            escape_html(&site_url),
            escape_html(&site_label)
        ));
    }
    if info_enabled {
        buttons.push(format!(
            "<a class=\"btn\" href=\"/guest/s/{}/info\">Informations &amp; activités</a>",
            escape_html(site)
        ));
    }
    if buttons.is_empty() {
        return None;
    }
    let body = format!(
        "    <h1>{}</h1>\n    <p class=\"sub\">Vous êtes connecté. Que souhaitez-vous faire ?</p>\n    <div class=\"actions\">\n      {}\n    </div>",
        escape_html(&title),
        buttons.join("\n      ")
    );
    Some(shell_page(state, &title, &body).await)
}

async fn show_info(State(state): State<Arc<AppState>>, Path(_site): Path<String>) -> Response {
    if get_setting(&state.pool, "info_enabled").await.as_deref() != Some("true") {
        return (
            StatusCode::NOT_FOUND,
            Html(
                "<!DOCTYPE html><html lang=\"fr\"><body><h1>Page introuvable</h1></body></html>"
                    .to_string(),
            ),
        )
            .into_response();
    }
    let title = get_setting(&state.pool, "info_title")
        .await
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Informations".into());
    let intro = get_setting(&state.pool, "info_intro")
        .await
        .unwrap_or_default();
    let links = parse_info_json(
        &get_setting(&state.pool, "info_links")
            .await
            .unwrap_or_default(),
    );
    let images = parse_info_json(
        &get_setting(&state.pool, "info_images")
            .await
            .unwrap_or_default(),
    );

    let mut body = format!("    <h1>{}</h1>\n", escape_html(&title));
    if !intro.is_empty() {
        body.push_str(&format!(
            "    <p class=\"intro\">{}</p>\n",
            escape_html(&intro)
        ));
    }
    for img in &images {
        body.push_str(&format!(
            "    <figure><img src=\"{}\" alt=\"{}\" loading=\"lazy\" referrerpolicy=\"no-referrer\"><figcaption>{}</figcaption></figure>\n",
            escape_html(&img.url),
            escape_html(&img.label),
            escape_html(&img.label)
        ));
    }
    if !links.is_empty() {
        body.push_str("    <ul class=\"links\">\n");
        for link in &links {
            body.push_str(&format!(
                "      <li><a class=\"btn\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a></li>\n",
                escape_html(&link.url),
                escape_html(&link.label)
            ));
        }
        body.push_str("    </ul>\n");
    }

    shell_page(&state, &title, &body).await.into_response()
}

fn theme_css(theme: &str, primary_color: &str) -> String {
    match theme {
        "dark" => format!(
            ":root{{--bg:#0f172a;--card:#1e293b;--text:#f8fafc;--muted:#cbd5e1;--border:#334155;--input-bg:#0f172a;--btn:{primary_color};--btn-text:#ffffff;--err-bg:#450a0a;--err-text:#fecaca;}}"
        ),
        _ => format!(
            ":root{{--bg:#f3f4f6;--card:#ffffff;--text:#111827;--muted:#374151;--border:#d1d5db;--input-bg:#ffffff;--btn:{primary_color};--btn-text:#ffffff;--err-bg:#fee2e2;--err-text:#991b1b;}}"
        ),
    }
}

fn urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

struct PageLang {
    strings: &'static crate::i18n::PortalStrings,
    enabled: Vec<&'static str>,
}

impl PageLang {
    fn resolve(headers: &HeaderMap, q_lang: Option<&str>) -> Self {
        let enabled = crate::i18n::enabled_langs();
        let strings = resolved_strings(&enabled, headers, q_lang);
        Self { strings, enabled }
    }
}

fn lang_query_string(mac: &str, ap: &str, url: &str) -> String {
    let mut qs = Vec::new();
    if !mac.is_empty() {
        qs.push(format!("id={}", urlencode(mac)));
    }
    if !ap.is_empty() {
        qs.push(format!("ap={}", urlencode(ap)));
    }
    if !url.is_empty() {
        qs.push(format!("url={}", urlencode(url)));
    }
    qs.join("&")
}

/// Paramètres d'affichage de la page de connexion, tous constructeurs.
pub struct PageParams<'a> {
    pub site: &'a str,
    pub mac: &'a str,
    pub ap: &'a str,
    pub url: &'a str,
    pub extras: &'a std::collections::HashMap<String, String>,
}

async fn render_page(
    state: &AppState,
    params: PageParams<'_>,
    error_msg: Option<&str>,
    lang: &PageLang,
) -> Html<String> {
    let PageParams {
        site,
        mac,
        ap,
        url,
        extras,
    } = params;
    let strings = lang.strings;
    let base_qs = lang_query_string(mac, ap, url);
    let switcher = if lang.enabled.len() > 1 {
        let links = lang
            .enabled
            .iter()
            .map(|l| {
                let qs = if base_qs.is_empty() {
                    format!("lang={l}")
                } else {
                    format!("{base_qs}&lang={l}")
                };
                format!(
                    "<a href=\"/guest/s/{site}?{qs}\" hreflang=\"{l}\">{l}</a>",
                    site = escape_html(site)
                )
            })
            .collect::<Vec<_>>()
            .join(" · ");
        format!(
            "<p class=\"langs\"><span>{}</span> {}</p>",
            strings.lang_switcher, links
        )
    } else {
        String::new()
    };
    let title = escape_html(
        &get_setting(&state.pool, "portal_title")
            .await
            .unwrap_or_else(|| "Accès Wi-Fi Invité".into()),
    );
    let subtitle = escape_html(
        &get_setting(&state.pool, "portal_subtitle")
            .await
            .unwrap_or_default(),
    );
    let color = escape_html(
        &get_setting(&state.pool, "primary_color")
            .await
            .unwrap_or_else(|| "#1d4ed8".into()),
    );
    let theme = get_setting(&state.pool, "portal_theme")
        .await
        .map(|t| {
            if t == "light" {
                "light".to_string()
            } else {
                "dark".to_string()
            }
        })
        .unwrap_or_else(|| "dark".into());
    let rgpd = escape_html(
        &get_setting(&state.pool, "rgpd_notice")
            .await
            .unwrap_or_default(),
    );
    let newsletter_enabled = get_setting(&state.pool, "newsletter_enabled")
        .await
        .as_deref()
        == Some("true");
    let newsletter_html = if newsletter_enabled {
        let label = escape_html(
            &get_setting(&state.pool, "newsletter_label")
                .await
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| strings.newsletter_consent_label.to_string()),
        );
        format!(
            r#"      <label class="field-label" for="newsletter_email">{email_label}</label>
      <input id="newsletter_email" type="email" name="newsletter_email" autocomplete="email" maxlength="254">
      <label class="rgpd" for="newsletter_consent">
        <input id="newsletter_consent" type="checkbox" name="newsletter_consent" value="on">
        <span>{label}</span>
      </label>
"#,
            email_label = strings.newsletter_email_label,
            label = label,
        )
    } else {
        String::new()
    };
    let vars = theme_css(&theme, &color);

    let err_html = error_msg
        .map(|e| {
            format!(
                "<div class=\"err\" role=\"alert\" aria-live=\"polite\">{}</div>",
                escape_html(e)
            )
        })
        .unwrap_or_default();
    let extras_html = extras
        .iter()
        .filter(|(k, _)| k.as_str() != "redirect_url")
        .map(|(k, v)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                escape_html(k),
                escape_html(v)
            )
        })
        .collect::<Vec<_>>()
        .join("\n      ");

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="{html_lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>{title}</title>
<style>
  {vars}
  *{{box-sizing:border-box}}
  body{{font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1rem}}
  .card{{background:var(--card);border:1px solid var(--border);padding:2rem;border-radius:14px;box-shadow:0 8px 30px rgba(0,0,0,.15);max-width:420px;width:100%}}
  h1{{margin:0 0 .5rem;font-size:1.5rem}}
  p.sub{{color:var(--muted);margin:0 0 1.5rem;font-size:.95rem;line-height:1.4}}
  label.field-label{{display:block;font-size:.9rem;font-weight:600;margin-bottom:.4rem}}
  input[type=text]{{width:100%;padding:.75rem;background:var(--input-bg);color:var(--text);border:1px solid var(--border);border-radius:8px;font-size:1rem;margin-bottom:1.25rem}}
  input:focus-visible,button:focus-visible{{outline:3px solid var(--btn);outline-offset:2px}}
  label.rgpd{{display:flex;gap:.6rem;align-items:flex-start;font-size:.85rem;color:var(--muted);margin-bottom:1.25rem;cursor:pointer;line-height:1.4}}
  input[type=checkbox]{{margin-top:.2rem;width:1.1rem;height:1.1rem;flex-shrink:0}}
  button{{width:100%;padding:.85rem;border:0;border-radius:8px;background:var(--btn);color:var(--btn-text);font-size:1rem;font-weight:600;cursor:pointer}}
  .err{{background:var(--err-bg);color:var(--err-text);padding:.75rem;border-radius:8px;margin-bottom:1rem;font-size:.9rem}}
  footer{{margin-top:1.5rem;font-size:.8rem;color:var(--muted)}}
  .langs{{margin-top:1rem;font-size:.85rem;color:var(--muted)}}
  .langs a{{color:var(--btn);text-decoration:none;font-weight:600}}
</style>
</head>
<body>
  <main class="card">
    <h1>{title}</h1>
    <p class="sub">{subtitle}</p>
    {err_html}
    <form method="post" action="/guest/s/{site}/authorize">
      <input type="hidden" name="client_mac" value="{mac}">
      <input type="hidden" name="ap_mac" value="{ap}">
      <input type="hidden" name="redirect_url" value="{url}">
      {extras_html}
      <label class="field-label" for="code">{label_code}</label>
      <input id="code" type="text" name="code" required autocomplete="off">
      <label class="rgpd" for="consent">
        <input id="consent" type="checkbox" name="consent" value="on" required>
        <span>{rgpd}</span>
      </label>
{newsletter_html}
      <button type="submit">{submit}</button>
    </form>
    {switcher}
  </main>
  <footer>{footer}</footer>
</body>
</html>"#,
        site = escape_html(site),
        mac = escape_html(mac),
        ap = escape_html(ap),
        url = escape_html(url),
        extras_html = extras_html,
        html_lang = strings.html_lang,
        label_code = strings.label_code,
        submit = strings.submit,
        footer = strings.footer,
        switcher = switcher,
        newsletter_html = newsletter_html,
    );
    Html(html)
}

#[derive(Deserialize)]
pub struct LangQuery {
    pub lang: Option<String>,
}

fn resolved_strings(
    enabled: &[&'static str],
    headers: &HeaderMap,
    q_lang: Option<&str>,
) -> &'static crate::i18n::PortalStrings {
    let accept = headers.get("accept-language").and_then(|v| v.to_str().ok());
    crate::i18n::catalog(crate::i18n::resolve(enabled, q_lang, accept))
}

/// Normalise les paramètres de redirection du contrôleur, tous constructeurs :
/// la MAC client, la MAC de l'AP et l'URL d'origine portent des noms
/// différents selon les fabricants (id/mac/client_mac, ap/apMac/ap_mac,
/// url/redirect/redirectUrl/orig_url).
fn pick<'a>(first: Option<&'a String>, rest: &[Option<&'a String>]) -> Option<&'a String> {
    first
        .into_iter()
        .chain(rest.iter().copied().flatten())
        .find(|v| !v.is_empty())
}

/// Plafonds anti-abus des paramètres constructeurs : 24 paramètres max,
/// 256 caractères par clé ou par valeur (les champs contrôlés — MAC, URL,
/// switch_url… — restent en deçà ; l'excédent est ignoré).
const EXTRAS_MAX_ENTRIES: usize = 24;
const EXTRAS_MAX_LEN: usize = 256;

pub fn cap_extras(
    extras: &std::collections::HashMap<String, String>,
) -> std::collections::HashMap<String, String> {
    extras
        .iter()
        .filter(|(k, v)| !k.is_empty() && k.len() <= EXTRAS_MAX_LEN && v.len() <= EXTRAS_MAX_LEN)
        .take(EXTRAS_MAX_ENTRIES)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

pub fn merge_extras(
    q: &std::collections::HashMap<String, String>,
    known: &[&str],
) -> std::collections::HashMap<String, String> {
    let filtered: std::collections::HashMap<String, String> = q
        .iter()
        .filter(|(k, v)| !known.contains(&k.as_str()) && !v.is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    cap_extras(&filtered)
}

async fn show_portal(
    State(state): State<Arc<AppState>>,
    Path(site): Path<String>,
    Query(q): Query<PortalQuery>,
    Query(lq): Query<LangQuery>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let lang = PageLang::resolve(&headers, lq.lang.as_deref());
    let mac = pick(q.id.as_ref(), &[q.client_mac.as_ref(), q.mac.as_ref()])
        .cloned()
        .unwrap_or_else(|| "00:00:00:00:00:00".into());
    let ap = pick(q.ap.as_ref(), &[q.ap_mac.as_ref(), q.ap_mac_camel.as_ref()])
        .cloned()
        .unwrap_or_default();
    let url = pick(
        q.url.as_ref(),
        &[
            q.redirect.as_ref(),
            q.orig_url.as_ref(),
            q.redirect_url_q.as_ref(),
        ],
    )
    .cloned()
    .unwrap_or_default();
    let extras = merge_extras(
        &q.extras,
        &[
            "id",
            "ap",
            "url",
            "lang",
            "client_mac",
            "mac",
            "ap_mac",
            "apMac",
            "redirect",
            "orig_url",
            "redirectUrl",
        ],
    );
    render_page(
        &state,
        PageParams {
            site: &site,
            mac: &mac,
            ap: &ap,
            url: &url,
            extras: &extras,
        },
        None,
        &lang,
    )
    .await
}

/// Juniper Mist poste la redirection du portail externe en formulaire
/// (champs ap_mac, client_mac…). On rend la même page de connexion.
async fn show_portal_post(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(site): Path<String>,
    Query(lq): Query<LangQuery>,
    headers: HeaderMap,
    Form(form): Form<RedirectForm>,
) -> Response {
    let lang = PageLang::resolve(&headers, lq.lang.as_deref());
    let ip = client_ip(&headers, addr, state.config.trust_proxy_headers);
    if !crate::db::check_rate_limit(
        &state.pool,
        "portal-auth",
        &ip,
        10,
        crate::db::RATE_LIMIT_WINDOW_SEC,
    )
    .await
    {
        state.metrics.portal_auth_rate_limited();
        warn!(ip = %ip, "Trop de requêtes sur le portail, requête rejetée");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(format!(
                "<!DOCTYPE html><html lang='{lang}'><head><meta charset='utf-8'><title>{title}</title></head><body style='font-family:sans-serif;text-align:center;padding:3rem'><main><h1>{title}</h1><p>{text}</p></main></body></html>",
                lang = lang.strings.html_lang,
                title = lang.strings.err_rate_limited_title,
                text = lang.strings.err_rate_limited_text,
            )),
        )
            .into_response();
    }
    let ap = form.ap_mac.clone().unwrap_or_default();
    let url = form.redirect_url.clone().unwrap_or_default();
    let mac = match form.client_mac.as_deref() {
        Some(m) if !m.is_empty() => crate::radius::normalize_mac(m),
        _ => "00:00:00:00:00:00".to_string(),
    };
    let mut extras = cap_extras(&form.extras);
    if !ap.is_empty() {
        extras.insert("ap_mac".into(), ap.clone());
    }
    if !mac.is_empty() {
        extras.insert("client_mac".into(), mac.clone());
    }
    if !url.is_empty() {
        extras.insert("redirect_url".into(), url.clone());
    }
    render_page(
        &state,
        PageParams {
            site: &site,
            mac: &mac,
            ap: &ap,
            url: &url,
            extras: &extras,
        },
        None,
        &lang,
    )
    .await
    .into_response()
}

async fn authorize_guest(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(site): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AuthForm>,
) -> Response {
    let ip = client_ip(&headers, addr, state.config.trust_proxy_headers);
    let lang = PageLang::resolve(&headers, None);
    let strings = lang.strings;
    if !crate::db::check_rate_limit(
        &state.pool,
        "portal-auth",
        &ip,
        10,
        crate::db::RATE_LIMIT_WINDOW_SEC,
    )
    .await
    {
        state.metrics.portal_auth_rate_limited();
        warn!(ip = %ip, "Trop de tentatives d'authentification, requête rejetée");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(format!(
                "<!DOCTYPE html><html lang='{lang}'><head><meta charset='utf-8'><title>{title}</title></head><body style='font-family:sans-serif;text-align:center;padding:3rem'><main><h1>{title}</h1><p>{text}</p></main></body></html>",
                lang = strings.html_lang,
                title = strings.err_rate_limited_title,
                text = strings.err_rate_limited_text,
            )),
        )
            .into_response();
    }

    let ap = form.ap_mac.clone().unwrap_or_default();
    let redir = form.redirect_url.clone().unwrap_or_default();
    let client_mac = crate::radius::normalize_mac(&form.client_mac);
    let filtered: std::collections::HashMap<String, String> = form
        .extras
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "code"
                    | "consent"
                    | "client_mac"
                    | "ap_mac"
                    | "redirect_url"
                    | "newsletter_email"
                    | "newsletter_consent"
            )
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let auth_extras = cap_extras(&filtered);

    if form.consent.as_deref() != Some("on") {
        return render_page(
            &state,
            PageParams {
                site: &site,
                mac: &client_mac,
                ap: &ap,
                url: &redir,
                extras: &auth_extras,
            },
            Some(strings.err_consent),
            &lang,
        )
        .await
        .into_response();
    }
    if !is_valid_mac(&client_mac) {
        return render_page(
            &state,
            PageParams {
                site: &site,
                mac: &client_mac,
                ap: &ap,
                url: &redir,
                extras: &auth_extras,
            },
            Some(strings.err_bad_mac),
            &lang,
        )
        .await
        .into_response();
    }

    let mut grant: Option<AuthGrant> = None;
    let mut auth_method = "";

    let v_hash = hash_voucher(&form.code, &state.config.master_key);
    let claim = sqlx::query(
        crate::db::q("UPDATE vouchers SET used_count = used_count + 1
         WHERE code_hash = ? AND used_count < max_devices AND (expires_at IS NULL OR expires_at > ?)"),
    )
    .bind(&v_hash)
    .bind(now_ts())
    .execute(&state.pool)
    .await;

    if claim.map(|r| r.rows_affected() > 0).unwrap_or(false) {
        type VoucherGrant = (i64, Option<i64>, Option<i64>, Option<i64>);
        let row: Option<VoucherGrant> = sqlx::query_as(
            crate::db::q("SELECT duration_minutes, quota_mb, up_kbps, down_kbps FROM vouchers WHERE code_hash = ?"),
        )
        .bind(&v_hash)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);

        if let Some((dur, quota, up, down)) = row {
            grant = Some(AuthGrant {
                duration_minutes: dur as u32,
                up_kbps: up.map(|v| v as u32),
                down_kbps: down.map(|v| v as u32),
                quota_mb: quota.map(|v| v as u32),
            });
            auth_method = "voucher";
        }
    }

    if grant.is_none() {
        if let Some(pass_hash) = get_setting(&state.pool, "guest_password_hash").await {
            if verify_password(&form.code, &pass_hash) {
                let dur: u32 = get_setting(&state.pool, "default_duration_min")
                    .await
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(120);
                grant = Some(AuthGrant {
                    duration_minutes: dur,
                    up_kbps: None,
                    down_kbps: None,
                    quota_mb: None,
                });
                auth_method = "password";
            }
        }
    }

    let Some(grant) = grant else {
        state.metrics.portal_auth_failed();
        warn!(mac = %client_mac, "Tentative d'authentification portail échouée");
        let exhausted: Option<i64> = sqlx::query_scalar(crate::db::q(
            "SELECT COUNT(*) FROM vouchers WHERE code_hash = ? AND used_count >= max_devices",
        ))
        .bind(&v_hash)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
        if exhausted.is_some()
            && crate::db::rate_limit_hit(&state.pool, "notify-voucher", "exhausted", 300).await == 1
        {
            crate::notify::send_webhook(
                state.config.webhook_url.as_deref(),
                state.config.webhook_token.as_deref(),
                "voucher_exhausted",
                serde_json::json!({"prefix": &v_hash[..4.min(v_hash.len())]}),
            )
            .await;
        }
        return render_page(
            &state,
            PageParams {
                site: &site,
                mac: &client_mac,
                ap: &ap,
                url: &redir,
                extras: &auth_extras,
            },
            Some(strings.err_bad_code),
            &lang,
        )
        .await
        .into_response();
    };

    let req = GuestRequest {
        client_mac: client_mac.clone(),
        ap_mac: form.ap_mac.clone().filter(|s| !s.is_empty()),
        site: site.clone(),
        extras: auth_extras.clone(),
    };

    if let Some(driver) = &state.driver {
        if let Err(e) = driver.authorize(&req, &grant).await {
            let msg = e.to_string();
            warn!(error = %msg, mac = %client_mac, "Erreur autorisation contrôleur Wi-Fi : passage en mode dégradé");
            if let Ok(mut h) = state.driver_health.lock() {
                h.record_failure(&msg);
            }
            crate::notify::send_webhook(
                state.config.webhook_url.as_deref(),
                state.config.webhook_token.as_deref(),
                "driver_error",
                serde_json::json!({"mac": client_mac, "site": site, "erreur": msg}),
            )
            .await;
            if auth_method == "voucher" {
                let _ = sqlx::query(crate::db::q(
                    "UPDATE vouchers SET used_count = used_count - 1
                     WHERE code_hash = ? AND used_count > 0",
                ))
                .bind(&v_hash)
                .execute(&state.pool)
                .await;
            }
            let expires_at = now_ts() + (grant.duration_minutes as i64 * 60);
            crate::notify::enqueue_pending_authorization(&state.pool, &req, &grant, expires_at)
                .await;
            return render_page(
                &state,
                PageParams {
                    site: &site,
                    mac: &client_mac,
                    ap: &ap,
                    url: &redir,
                    extras: &auth_extras,
                },
                Some(strings.err_degraded),
                &lang,
            )
            .await
            .into_response();
        }
        if let Ok(mut h) = state.driver_health.lock() {
            h.record_ok();
        }
    } else {
        warn!(mac = %client_mac, "Mode DRY-RUN : session validée localement");
    }

    let now = now_ts();
    let expires = now + (grant.duration_minutes as i64 * 60);
    if let Err(e) = sqlx::query(
        crate::db::q("INSERT INTO sessions (id, client_mac, ap_mac, driver_type, auth_method, authorized_at, expires_at, consent_version, site)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'v1', ?)"),
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&client_mac)
    .bind(&ap)
    .bind(state.config.driver.as_str())
    .bind(auth_method)
    .bind(now)
    .bind(expires)
    .bind(&site)
    .execute(&state.pool)
    .await
    {
        error!(error = %e, mac = %client_mac, "Échec de la persistance de la session");
    }

    state.metrics.portal_auth_ok();
    info!(mac = %client_mac, method = auth_method, duration = grant.duration_minutes, "Client autorisé");

    if form.newsletter_consent.as_deref() == Some("on") {
        if let Some(email) = form.newsletter_email.as_deref().map(str::trim) {
            if is_valid_email(email) {
                let email = email.to_lowercase();
                match crate::crypto::encrypt_secret(&email, &state.config.master_key) {
                    Ok(encrypted) => {
                        let rows: Vec<(i64, String)> = sqlx::query_as(crate::db::q(
                            "SELECT id, email_encrypted FROM newsletter",
                        ))
                        .fetch_all(&state.pool)
                        .await
                        .unwrap_or_default();
                        let existing = rows
                            .into_iter()
                            .find(|(_, enc)| {
                                crate::crypto::decrypt_secret(enc, &state.config.master_key)
                                    .map(|dec| dec == email)
                                    .unwrap_or(false)
                            })
                            .map(|(id, _)| id);
                        let res = if let Some(id) = existing {
                            sqlx::query(crate::db::q(
                                "UPDATE newsletter SET consented_at = ?, consent_version = 'v1', site = ? WHERE id = ?",
                            ))
                            .bind(now)
                            .bind(&site)
                            .bind(id)
                            .execute(&state.pool)
                            .await
                        } else {
                            sqlx::query(crate::db::q(
                                "INSERT INTO newsletter (email_encrypted, consent_version, consented_at, site)
                                 VALUES (?, 'v1', ?, ?)",
                            ))
                            .bind(&encrypted)
                            .bind(now)
                            .bind(&site)
                            .execute(&state.pool)
                            .await
                        };
                        if let Err(e) = res {
                            error!(error = %e, "Échec de l'enregistrement du consentement newsletter");
                        }
                    }
                    Err(e) => error!(error = %e, "Échec du chiffrement de l'e-mail newsletter"),
                }
            }
        }
    }

    if let Some(driver) = &state.driver {
        if let Some(handoff) = driver.handoff(&req, &grant) {
            return render_handoff(&state, &lang, handoff).await;
        }
    }

    if get_setting(&state.pool, "landing_enabled").await.as_deref() == Some("true") {
        if let Some(page) = render_landing(&state, &site, &redir).await {
            return page.into_response();
        }
    }
    if is_redirect_allowed(&redir, &state.config.allowed_redirect_hosts) {
        Redirect::to(&redir).into_response()
    } else {
        if !redir.is_empty() {
            warn!(redirect = %redir, "Redirection ignorée : hôte absent de ALLOWED_REDIRECT_HOSTS");
        }
        Html(format!(
            "<!DOCTYPE html><html lang='{lang}'><head><meta charset='utf-8'><title>{title}</title></head><body style='font-family:sans-serif;text-align:center;padding:3rem'><main><h1>{title}</h1><p>{text}</p></main></body></html>",
            lang = strings.html_lang,
            title = strings.connected_title,
            text = strings.connected_text,
        ))
        .into_response()
    }
}

/// Écran de handoff navigateur (Mist, Catalyst 9800, Aruba) : redirection 302
/// ou formulaire à soumettre d'un clic, sans JavaScript (CSP stricte).
///
/// La CSP de la réponse autorise explicitement `form-action` vers l'hôte du
/// contrôleur/NAS : la politique par défaut du routeur (`form-action 'self'`)
/// bloquerait la soumission du formulaire vers l'équipement.
async fn render_handoff(
    state: &AppState,
    lang: &PageLang,
    handoff: crate::drivers::Handoff,
) -> Response {
    let strings = lang.strings;
    match handoff {
        crate::drivers::Handoff::Redirect(url) => {
            info!(url = %url, "Handoff navigateur : redirection constructeur");
            Redirect::to(&url).into_response()
        }
        crate::drivers::Handoff::FormPost { url, fields } => {
            let inputs = fields
                .iter()
                .map(|(k, v)| {
                    format!(
                        "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                        escape_html(k),
                        escape_html(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n        ");
            let (theme, color) = shell_settings(state).await;
            let title = get_setting(&state.pool, "portal_title")
                .await
                .unwrap_or_else(|| "Accès Wi-Fi Invité".into());
            let vars = theme_css(&theme, &color);
            let body = format!(
                r#"    <h1>{title}</h1>
    <p class="sub">{text}</p>
    <form method="post" action="{action}">
        {inputs}
        <button class="btn" type="submit">{button}</button>
    </form>"#,
                title = escape_html(&title),
                text = strings.handoff_text,
                action = escape_html(&url),
                inputs = inputs,
                button = strings.handoff_button,
            );
            info!(url = %url, "Handoff navigateur : formulaire constructeur");
            let csp = format!(
                "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' https:; form-action 'self' {}; frame-ancestors 'none'; base-uri 'none'",
                redirect_host(&url).unwrap_or_default()
            );
            let mut resp = Html(format!(
                r#"<!DOCTYPE html>
<html lang="{html_lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>{title}</title>
<style>
  {vars}
  *{{box-sizing:border-box}}
  body{{font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1rem}}
  .card{{background:var(--card);border:1px solid var(--border);padding:2rem;border-radius:14px;box-shadow:0 8px 30px rgba(0,0,0,.15);max-width:560px;width:100%}}
  h1{{margin:0 0 .5rem;font-size:1.5rem}}
  p.sub{{color:var(--muted);margin:0 0 1.5rem;font-size:.95rem;line-height:1.4}}
  button.btn{{display:block;text-align:center;padding:.85rem;border:0;border-radius:8px;background:var(--btn);color:var(--btn-text);font-size:1rem;font-weight:600;cursor:pointer;width:100%}}
  button.btn:focus-visible{{outline:3px solid var(--btn);outline-offset:2px}}
  footer{{margin-top:1.5rem;font-size:.8rem;color:var(--muted)}}
</style>
</head>
<body>
  <main class="card">
{body}
  </main>
  <footer>{footer}</footer>
</body>
</html>"#,
                html_lang = strings.html_lang,
                title = escape_html(&title),
                vars = vars,
                body = body,
                footer = strings.footer,
            ))
            .into_response();
            if let Ok(v) = header::HeaderValue::from_str(&csp) {
                resp.headers_mut()
                    .insert(header::CONTENT_SECURITY_POLICY, v);
            }
            resp
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mac_validation() {
        assert!(is_valid_mac("aa:bb:cc:dd:ee:ff"));
        assert!(is_valid_mac("00:1A:2B:3C:4D:5E"));
        assert!(!is_valid_mac("aa:bb:cc:dd:ee"));
        assert!(!is_valid_mac("zz:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn test_redirect_host() {
        assert_eq!(
            redirect_host("https://Example.com/path?x=1"),
            Some("example.com".into())
        );
        assert_eq!(
            redirect_host("http://evil.com:8080@good.com/"),
            Some("good.com".into())
        );
        assert_eq!(redirect_host("https://good.com"), Some("good.com".into()));
        assert_eq!(redirect_host("/relative/path"), None);
        assert_eq!(redirect_host("javascript:alert(1)"), None);
        assert_eq!(redirect_host(""), None);
    }

    #[test]
    fn test_redirect_allowed() {
        let allowed = vec!["example.com".to_string(), "wifi.monsite.fr".to_string()];
        assert!(is_redirect_allowed("https://example.com/a", &allowed));
        assert!(is_redirect_allowed("http://EXAMPLE.com/a", &allowed));
        assert!(is_redirect_allowed("https://wifi.monsite.fr", &allowed));
        assert!(!is_redirect_allowed("https://evil.com/a", &allowed));
        assert!(!is_redirect_allowed(
            "https://sub.example.com.evil.com/",
            &allowed
        ));
        assert!(!is_redirect_allowed("/local", &allowed));
    }

    #[test]
    fn test_validate_http_url() {
        assert!(validate_http_url("https://monsite.fr"));
        assert!(validate_http_url("http://monsite.fr/activites"));
        assert!(!validate_http_url("javascript:alert(1)"));
        assert!(!validate_http_url("ftp://monsite.fr"));
        assert!(!validate_http_url("https://"));
        assert!(!validate_http_url(""));
    }

    #[test]
    fn test_parse_info_entries() {
        let entries = parse_info_entries(
            "Horaires | https://monsite.fr/horaires\n\nBar & restaurant | https://monsite.fr/bar",
            10,
        )
        .unwrap();
        assert_eq!(
            entries,
            vec![
                InfoEntry {
                    label: "Horaires".into(),
                    url: "https://monsite.fr/horaires".into()
                },
                InfoEntry {
                    label: "Bar & restaurant".into(),
                    url: "https://monsite.fr/bar".into()
                },
            ]
        );
    }

    #[test]
    fn test_parse_info_entries_rejects_bad_format() {
        assert!(parse_info_entries("pas de séparateur", 10).is_err());
        assert!(parse_info_entries("Label | javascript:alert(1)", 10).is_err());
        assert!(parse_info_entries(" | https://monsite.fr", 10).is_err());
        assert!(parse_info_entries("A | https://a.fr\nB | https://b.fr", 1).is_err());
    }
}
