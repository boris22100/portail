use crate::{
    crypto::{
        constant_time_eq, escape_html, generate_session_token, generate_voucher_code, hash_password,
        hash_voucher,
    },
    db::{get_setting, now_ts, set_setting},
    ratelimit::client_ip,
    AppState,
};
use axum::{
    extract::{ConnectInfo, Form, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tower_http::set_header::SetResponseHeaderLayer;

const SESSION_TTL: Duration = Duration::from_secs(8 * 3600);

struct SessionData {
    last_seen: Instant,
    csrf: String,
}

#[derive(Default)]
pub struct SessionStore {
    sessions: Mutex<std::collections::HashMap<String, SessionData>>,
}

impl SessionStore {
    pub fn create(&self) -> (String, String) {
        let token = generate_session_token();
        let csrf = generate_session_token();
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.clone(), SessionData { last_seen: Instant::now(), csrf: csrf.clone() });
        (token, csrf)
    }

    pub fn csrf_of(&self, token: &str) -> Option<String> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let data = sessions.get_mut(token)?;
        if data.last_seen.elapsed() > SESSION_TTL {
            sessions.remove(token);
            return None;
        }
        data.last_seen = Instant::now();
        Some(data.csrf.clone())
    }

    pub fn remove(&self, token: &str) {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(token);
    }
}

#[derive(Deserialize)]
pub struct SettingsForm {
    pub portal_title: String,
    pub portal_subtitle: String,
    pub portal_theme: String,
    pub primary_color: String,
    pub rgpd_notice: String,
    pub default_duration_min: u32,
    pub guest_password: Option<String>,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct VoucherForm {
    pub duration_minutes: u32,
    pub max_devices: u32,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct LogoutForm {
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct DeleteMacForm {
    pub mac: String,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct PrivacyQuery {
    pub mac: Option<String>,
    pub format: Option<String>,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout))
        .route("/settings", post(save_settings))
        .route("/vouchers", post(create_voucher))
        .route("/privacy", get(privacy_page))
        .route("/privacy/delete", post(delete_guest_data))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .with_state(state)
}

fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').map(str::trim).find_map(|c| {
        let (k, v) = c.split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

fn is_https(headers: &HeaderMap) -> bool {
    headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https")
}

fn session_cookie(token: &str, secure: bool) -> HeaderValue {
    let secure_flag = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("admin_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800{secure_flag}"))
        .expect("cookie header valide")
}

fn expired_cookie(name: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("{name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")).expect("cookie header valide")
}

fn login_csrf_cookie(token: &str, secure: bool) -> HeaderValue {
    let secure_flag = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("login_csrf={token}; Path=/login; HttpOnly; SameSite=Strict{secure_flag}"))
        .expect("cookie header valide")
}

fn redirect_login() -> Response {
    Redirect::to("/login").into_response()
}

async fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    let Some(token) = get_cookie(headers, "admin_session") else {
        return Err(redirect_login());
    };
    state
        .admin_sessions
        .csrf_of(&token)
        .ok_or_else(redirect_login)
}

const BASE_STYLE: &str = r#"
  :root{--bg:#090d16;--card:#111827;--text:#f8fafc;--muted:#cbd5e1;--border:#1f2937;--input:#090d16;--accent:#047857;--err-bg:#450a0a;--err-text:#fecaca}
  @media (prefers-color-scheme: light){:root{--bg:#f3f4f6;--card:#ffffff;--text:#111827;--muted:#374151;--border:#e5e7eb;--input:#ffffff;--accent:#1d4ed8;--err-bg:#fee2e2;--err-text:#991b1b}}
  *{box-sizing:border-box}
  body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);max-width:760px;margin:2rem auto;padding:0 1rem}
  section{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:1.5rem;margin-bottom:1.5rem}
  label{display:block;font-weight:600;margin-top:.85rem}
  input,textarea,select{width:100%;padding:.6rem;margin-top:.3rem;background:var(--input);color:var(--text);border:1px solid var(--border);border-radius:6px;font-size:1rem}
  input[type=color]{height:2.75rem;padding:.2rem}
  button{margin-top:1.1rem;padding:.7rem 1.3rem;background:var(--accent);color:#fff;border:0;border-radius:6px;font-weight:600;cursor:pointer}
  table{width:100%;border-collapse:collapse;margin-top:1rem;font-size:.9rem}
  th,td{border:1px solid var(--border);padding:.5rem;text-align:left}
  .err{background:var(--err-bg);color:var(--err-text);padding:.75rem;border-radius:8px;margin-bottom:1rem;font-size:.9rem}
"#;

async fn login_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if get_cookie(&headers, "admin_session")
        .map(|t| state.admin_sessions.csrf_of(&t).is_some())
        .unwrap_or(false)
    {
        return Redirect::to("/").into_response();
    }
    let token = generate_session_token();
    let secure = is_https(&headers);
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connexion - BoWiz Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <main>
    <h1>Administration BoWiz Portail</h1>
    <form method="post" action="/login">
      <input type="hidden" name="_csrf" value="{token}">
      <label for="user">Identifiant</label>
      <input id="user" type="text" name="username" required autocomplete="username">
      <label for="pwd">Mot de passe</label>
      <input id="pwd" type="password" name="password" required autocomplete="current-password">
      <button type="submit">Se connecter</button>
    </form>
  </main>
</body>
</html>"#
    );
    (
        [(header::SET_COOKIE, login_csrf_cookie(&token, secure))],
        Html(html),
    )
        .into_response()
}

async fn login_submit(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let ip = client_ip(&headers, addr);
    if !state.admin_limiter.check(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Trop de tentatives de connexion. Réessayez dans une minute.",
        )
            .into_response();
    }
    let Some(csrf_cookie) = get_cookie(&headers, "login_csrf") else {
        return (StatusCode::FORBIDDEN, "Jeton CSRF manquant").into_response();
    };
    if !constant_time_eq(&csrf_cookie, &form._csrf) {
        return (StatusCode::FORBIDDEN, "Jeton CSRF invalide").into_response();
    }
    let user_ok = constant_time_eq(&form.username, &state.config.admin_user);
    let pass_ok = constant_time_eq(&form.password, &state.config.admin_password);
    if !(user_ok && pass_ok) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"Captive Admin\"")],
            "Identifiants invalides",
        )
            .into_response();
    }
    let (token, _) = state.admin_sessions.create();
    let secure = is_https(&headers);
    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, session_cookie(&token, secure));
    resp.headers_mut()
        .append(header::SET_COOKIE, expired_cookie("login_csrf"));
    resp
}

async fn logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    let Some(token) = get_cookie(&headers, "admin_session") else {
        return redirect_login();
    };
    let Some(csrf) = state.admin_sessions.csrf_of(&token) else {
        return redirect_login();
    };
    if !constant_time_eq(&csrf, &form._csrf) {
        return (StatusCode::FORBIDDEN, "Jeton CSRF invalide").into_response();
    }
    state.admin_sessions.remove(&token);
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, expired_cookie("admin_session"));
    resp
}

async fn dashboard(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let csrf = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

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
<style>{BASE_STYLE}</style>
</head>
<body>
  <main>
    <h1>Administration BoWiz Portail</h1>
    <p>Sessions actives : <strong>{active_sessions}</strong></p>

    <section>
      <h2>Générer un Bon (Voucher)</h2>
      <form method="post" action="/vouchers">
        <input type="hidden" name="_csrf" value="{csrf}">
        <label for="v_dur">Durée (minutes)</label>
        <input id="v_dur" type="number" name="duration_minutes" value="120" required>
        <label for="v_dev">Appareils max</label>
        <input id="v_dev" type="number" name="max_devices" value="1" required>
        <button type="submit">Créer un voucher</button>
      </form>
    </section>

    <section>
      <h2>Personnalisation &amp; Mot de passe invité</h2>
      <form method="post" action="/settings">
        <input type="hidden" name="_csrf" value="{csrf}">
        <label for="p_title">Titre</label>
        <input id="p_title" type="text" name="portal_title" value="{title}">
        <label for="p_sub">Sous-titre</label>
        <input id="p_sub" type="text" name="portal_subtitle" value="{subtitle}">
        <label for="p_theme">Thème du portail</label>
        <select id="p_theme" name="portal_theme">
          <option value="bowiz" {sel_bowiz}>BoWiz (Sombre &amp; Émeraude)</option>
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

    <section>
      <h2>Données personnelles (RGPD)</h2>
      <p><a href="/privacy">Rechercher, exporter ou effacer les données</a> associées à une adresse MAC.</p>
    </section>

    <section>
      <h2>Session</h2>
      <form method="post" action="/logout">
        <input type="hidden" name="_csrf" value="{csrf}">
        <button type="submit">Se déconnecter</button>
      </form>
    </section>
  </main>
</body>
</html>"#
    );
    Html(html).into_response()
}

struct SessionRecord {
    client_mac: String,
    ap_mac: Option<String>,
    auth_method: String,
    authorized_at: i64,
    expires_at: i64,
}

async fn fetch_sessions(pool: &sqlx::SqlitePool, mac: &str) -> Result<Vec<SessionRecord>, sqlx::Error> {
    let rows: Vec<(String, Option<String>, String, i64, i64)> = sqlx::query_as(
        "SELECT client_mac, ap_mac, auth_method, authorized_at, expires_at
         FROM sessions WHERE client_mac = ? ORDER BY authorized_at DESC LIMIT 100",
    )
    .bind(mac)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(client_mac, ap_mac, auth_method, authorized_at, expires_at)| SessionRecord {
            client_mac,
            ap_mac,
            auth_method,
            authorized_at,
            expires_at,
        })
        .collect())
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn sessions_csv(sessions: &[SessionRecord]) -> String {
    let mut out = String::from("client_mac,ap_mac,auth_method,authorized_at,expires_at\n");
    for s in sessions {
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            csv_escape(&s.client_mac),
            csv_escape(s.ap_mac.as_deref().unwrap_or_default()),
            csv_escape(&s.auth_method),
            s.authorized_at,
            s.expires_at
        ));
    }
    out
}

async fn privacy_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PrivacyQuery>,
) -> Response {
    let csrf = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let mac = q.mac.as_deref().filter(|m| !m.is_empty());
    let sessions = match mac {
        Some(mac) => fetch_sessions(&state.pool, mac).await.unwrap_or_default(),
        None => Vec::new(),
    };

    if q.format.as_deref() == Some("csv") {
        let Some(mac) = mac else {
            return (StatusCode::BAD_REQUEST, "Paramètre mac requis").into_response();
        };
        let safe_mac = mac.replace(['"', '\r', '\n'], "");
        return (
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8")),
                (
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_str(&format!("attachment; filename=\"gdpr-export-{safe_mac}.csv\""))
                        .unwrap_or(HeaderValue::from_static("attachment")),
                ),
            ],
            sessions_csv(&sessions),
        )
            .into_response();
    }

    let mut rows_html = String::new();
    for s in &sessions {
        rows_html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(s.ap_mac.as_deref().unwrap_or_default()),
            escape_html(&s.auth_method),
            s.authorized_at,
            s.expires_at
        ));
    }
    if rows_html.is_empty() {
        rows_html = "<tr><td colspan=\"4\">Aucune donnée pour cette adresse MAC.</td></tr>".into();
    }

    let mac_display = mac.map(escape_html).unwrap_or_else(|| "Aucune adresse MAC recherchée.".into());
    let mac_qs = mac.map(escape_html).unwrap_or_default();
    let count = sessions.len();

    let delete_form = match mac {
        Some(mac) => {
            let mac_hidden = escape_html(mac);
            format!(
                r#"<form method="post" action="/privacy/delete">
        <input type="hidden" name="_csrf" value="{csrf}">
        <label for="d_mac">Adresse MAC à effacer</label>
        <input id="d_mac" type="text" name="mac" value="{mac_hidden}" required>
        <button type="submit">Effacer définitivement les données de cette MAC</button>
      </form>"#
            )
        }
        None => String::new(),
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RGPD - BoWiz Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <main>
    <h1>Données personnelles (RGPD)</h1>
    <p><a href="/">Retour au tableau de bord</a></p>

    <section>
      <h2>Rechercher</h2>
      <form method="get" action="/privacy">
        <label for="q_mac">Adresse MAC</label>
        <input id="q_mac" type="text" name="mac" placeholder="aa:bb:cc:dd:ee:ff" required>
        <button type="submit">Rechercher</button>
      </form>
    </section>

    <section>
      <h2>Résultats</h2>
      <p>Recherche : <strong>{mac_display}</strong> — {count} enregistrement(s).</p>
      <table>
        <thead><tr><th scope="col">AP</th><th scope="col">Méthode</th><th scope="col">Autorisé à</th><th scope="col">Expire à</th></tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
      <p><a href="/privacy?mac={mac_qs}&amp;format=csv">Exporter en CSV</a> (droit d'accès et de portabilité).</p>
    </section>

    <section>
      <h2>Effacement (droit à l'oubli, art. 17)</h2>
      {delete_form}
    </section>
  </main>
</body>
</html>"#
    );
    Html(html).into_response()
}

async fn delete_guest_data(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<DeleteMacForm>,
) -> Response {
    let csrf = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&csrf, &form._csrf) {
        return (StatusCode::FORBIDDEN, "Jeton CSRF invalide").into_response();
    }
    if !crate::portal::is_valid_mac(&form.mac) {
        return (StatusCode::BAD_REQUEST, "Adresse MAC invalide").into_response();
    }
    let res = sqlx::query("DELETE FROM sessions WHERE client_mac = ?")
        .bind(&form.mac)
        .execute(&state.pool)
        .await;
    match res {
        Ok(_) => Redirect::to(&format!("/privacy?mac={}", form.mac)).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Erreur de suppression").into_response(),
    }
}

async fn save_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    let csrf = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&csrf, &form._csrf) {
        return (StatusCode::FORBIDDEN, "Jeton CSRF invalide").into_response();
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
    let csrf = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&csrf, &form._csrf) {
        return (StatusCode::FORBIDDEN, "Jeton CSRF invalide").into_response();
    }
    let code = generate_voucher_code();
    let hash = hash_voucher(&code, &state.config.master_key);
    let prefix = &code[..4];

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_store_roundtrip() {
        let store = SessionStore::default();
        let (token, csrf) = store.create();
        assert_eq!(store.csrf_of(&token).as_deref(), Some(csrf.as_str()));
        store.remove(&token);
        assert_eq!(store.csrf_of(&token), None);
    }

    #[test]
    fn test_session_store_unknown_token() {
        let store = SessionStore::default();
        assert_eq!(store.csrf_of("inexistant"), None);
    }

    #[test]
    fn test_cookie_parsing() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; admin_session=abc123; b=2"),
        );
        assert_eq!(get_cookie(&headers, "admin_session"), Some("abc123".into()));
        assert_eq!(get_cookie(&headers, "missing"), None);
    }

    #[test]
    fn test_csv_escape() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }
}
