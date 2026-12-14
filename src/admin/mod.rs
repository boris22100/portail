use crate::{
    crypto::{escape_html, generate_voucher_code, hash_password, hash_voucher},
    db::{get_setting, now_ts, set_setting},
    AppState,
};
use axum::{
    extract::{Form, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use std::sync::Arc;
use tower_http::set_header::SetResponseHeaderLayer;

#[derive(Deserialize)]
pub struct SettingsForm {
    pub portal_title: String,
    pub portal_subtitle: String,
    pub portal_theme: String,
    pub primary_color: String,
    pub rgpd_notice: String,
    pub default_duration_min: u32,
    pub guest_password: Option<String>,
}

#[derive(Deserialize)]
pub struct VoucherForm {
    pub duration_minutes: u32,
    pub max_devices: u32,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/settings", post(save_settings))
        .route("/vouchers", post(create_voucher))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .with_state(state)
}

fn check_admin_auth(headers: &HeaderMap, state: &AppState) -> bool {
    let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(b64) = auth.strip_prefix("Basic ") else {
        return false;
    };
    let decoded = base64_decode(b64);
    let expected = format!("{}:{}", state.config.admin_user, state.config.admin_password);
    decoded.as_deref() == Some(expected.as_str())
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"Captive Admin\"")],
        "Authentification requise",
    )
        .into_response()
}

async fn dashboard(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_admin_auth(&headers, &state) {
        return unauthorized();
    }

    let title = escape_html(&get_setting(&state.pool, "portal_title").await.unwrap_or_default());
    let subtitle = escape_html(&get_setting(&state.pool, "portal_subtitle").await.unwrap_or_default());
    let theme = get_setting(&state.pool, "portal_theme").await.unwrap_or_else(|| "bowiz".into());
    let color = escape_html(&get_setting(&state.pool, "primary_color").await.unwrap_or_else(|| "#1d4ed8".into()));
    let rgpd = escape_html(&get_setting(&state.pool, "rgpd_notice").await.unwrap_or_default());
    let dur = escape_html(&get_setting(&state.pool, "default_duration_min").await.unwrap_or_else(|| "120".into()));

    let sel_light = if theme == "light" { "selected" } else { "" };
    let sel_dark = if theme == "dark" { "selected" } else { "" };
    let sel_bowiz = if theme == "bowiz" { "selected" } else { "" };

    let active_sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE expires_at > ?")
        .bind(now_ts())
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin - BoWiz Portail</title>
<style>
  :root{{--bg:#090d16;--card:#111827;--text:#f8fafc;--muted:#cbd5e1;--border:#1f2937;--input:#090d16;--accent:#059669}}
  @media (prefers-color-scheme: light){{:root{{--bg:#f3f4f6;--card:#ffffff;--text:#111827;--muted:#374151;--border:#e5e7eb;--input:#ffffff;--accent:#1d4ed8}}}}
  *{{box-sizing:border-box}}
  body{{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);max-width:760px;margin:2rem auto;padding:0 1rem}}
  section{{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:1.5rem;margin-bottom:1.5rem}}
  label{{display:block;font-weight:600;margin-top:.85rem}}
  input,textarea,select{{width:100%;padding:.6rem;margin-top:.3rem;background:var(--input);color:var(--text);border:1px solid var(--border);border-radius:6px;font-size:1rem}}
  input[type=color]{{height:2.75rem;padding:.2rem}}
  button{{margin-top:1.1rem;padding:.7rem 1.3rem;background:var(--accent);color:#fff;border:0;border-radius:6px;font-weight:600;cursor:pointer}}
</style>
</head>
<body>
  <main>
    <h1>Administration BoWiz Portail</h1>
    <p>Sessions actives : <strong>{active_sessions}</strong></p>

    <section>
      <h2>Générer un Bon (Voucher)</h2>
      <form method="post" action="/vouchers">
        <label for="v_dur">Durée (minutes)</label>
        <input id="v_dur" type="number" name="duration_minutes" value="120" required>
        <label for="v_dev">Appareils max</label>
        <input id="v_dev" type="number" name="max_devices" value="1" required>
        <button type="submit">Créer un voucher</button>
      </form>
    </section>

    <section>
      <h2>Personnalisation & Mot de passe invité</h2>
      <form method="post" action="/settings">
        <label for="p_title">Titre</label>
        <input id="p_title" type="text" name="portal_title" value="{title}">
        <label for="p_sub">Sous-titre</label>
        <input id="p_sub" type="text" name="portal_subtitle" value="{subtitle}">
        <label for="p_theme">Thème du portail</label>
        <select id="p_theme" name="portal_theme">
          <option value="bowiz" {sel_bowiz}>BoWiz (Sombre & Émeraude)</option>
          <option value="light" {sel_light}>Clair</option>
          <option value="dark" {sel_dark}>Sombre</option>
        </select>
        <label for="p_color">Couleur principale (thèmes Clair/Sombre)</label>
        <input id="p_color" type="color" name="primary_color" value="{color}">
        <label for="p_dur">Durée par défaut (min)</label>
        <input id="p_dur" type="number" name="default_duration_min" value="{dur}">
        <label for="p_rgpd">Mention RGPD</label>
        <textarea id="p_rgpd" name="rgpd_notice" rows="3">{rgpd}</textarea>
        <label for="p_pwd">Nouveau mot de passe invité (laisser vide pour ne pas changer)</label>
        <input id="p_pwd" type="password" name="guest_password">
        <button type="submit">Enregistrer</button>
      </form>
    </section>
  </main>
</body>
</html>"#
    );
    Html(html).into_response()
}

async fn save_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    if !check_admin_auth(&headers, &state) {
        return unauthorized();
    }
    let theme = match form.portal_theme.as_str() {
        "light" | "dark" | "bowiz" => form.portal_theme.as_str(),
        _ => "bowiz",
    };
    let _ = set_setting(&state.pool, "portal_title", &form.portal_title).await;
    let _ = set_setting(&state.pool, "portal_subtitle", &form.portal_subtitle).await;
    let _ = set_setting(&state.pool, "portal_theme", theme).await;
    let _ = set_setting(&state.pool, "primary_color", &form.primary_color).await;
    let _ = set_setting(&state.pool, "rgpd_notice", &form.rgpd_notice).await;
    let _ = set_setting(&state.pool, "default_duration_min", &form.default_duration_min.to_string()).await;

    if let Some(pwd) = form.guest_password.filter(|s| !s.is_empty()) {
        if let Ok(hashed) = hash_password(&pwd) {
            let _ = set_setting(&state.pool, "guest_password_hash", &hashed).await;
        }
    }
    Redirect::to("/").into_response()
}

async fn create_voucher(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<VoucherForm>,
) -> Response {
    if !check_admin_auth(&headers, &state) {
        return unauthorized();
    }
    let code = generate_voucher_code();
    let hash = hash_voucher(&code, &state.config.master_key);
    let prefix = &code[..5];

    let _ = sqlx::query(
        "INSERT INTO vouchers (code_hash, code_prefix, duration_minutes, max_devices, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&hash)
    .bind(prefix)
    .bind(form.duration_minutes as i64)
    .bind(form.max_devices as i64)
    .bind(now_ts())
    .execute(&state.pool)
    .await;

    Html(format!(
        "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'><title>Voucher créé</title></head>\
         <body style='font-family:sans-serif;padding:2rem'><main>\
         <h1>Voucher créé (affiché une seule fois)</h1>\
         <p style='font-size:2rem;font-family:monospace;letter-spacing:2px'><strong>{code}</strong></p>\
         <a href='/'>Retour au tableau de bord</a></main></body></html>"
    ))
    .into_response()
}

pub fn base64_decode(input: &str) -> Option<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes().filter(|&c| c != b'=') {
        let val = TABLE.iter().position(|&c| c == b)? as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_decode() {
        assert_eq!(base64_decode("YWRtaW46c2VjcmV0"), Some("admin:secret".to_string()));
    }
}
