use crate::{
    audit::log_event,
    crypto::{
        constant_time_eq, contrast_ratio_vs_white, escape_html, generate_session_token,
        generate_totp_secret, generate_voucher_code, hash_password, hash_token, hash_voucher,
        verify_password, verify_totp,
    },
    db::{get_setting, now_ts, parse_datetime_local, set_setting},
    ratelimit::client_ip,
    AppState,
};
use anyhow::Result;
use axum::{
    body::Body,
    extract::{ConnectInfo, Form, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::{error, info, warn};

const SESSION_TTL_SEC: i64 = 8 * 3600;

/// Crée une session admin persistée en base : (token, csrf).
/// Le jeton est stocké hashé avec la clé maître (pepper) : une fuite de la
/// base ne permet pas de rejouer les cookies de session.
pub async fn create_session(
    pool: &crate::db::DbPool,
    master_key: &[u8; 32],
    username: &str,
) -> Result<(String, String), sqlx::Error> {
    let token = generate_session_token();
    let csrf = generate_session_token();
    let now = now_ts();
    sqlx::query(crate::db::q(
        "INSERT INTO admin_sessions (token_hash, csrf, created_at, last_seen, username)
         VALUES (?, ?, ?, ?, ?)",
    ))
    .bind(hash_token(&token, master_key))
    .bind(&csrf)
    .bind(now)
    .bind(now)
    .bind(username)
    .execute(pool)
    .await?;
    Ok((token, csrf))
}

/// Session admin authentifiée : jeton CSRF, compte et rôle.
#[derive(Clone, Debug, PartialEq)]
pub struct AdminSession {
    pub csrf: String,
    pub username: String,
    pub role: String,
}

/// Retourne la session admin si le jeton est valide (TTL 8 h glissant),
/// rafraîchit `last_seen` et purge opportunément les sessions expirées.
/// Une session liée à un compte supprimé est refusée.
pub async fn session_info(
    pool: &crate::db::DbPool,
    master_key: &[u8; 32],
    token: &str,
) -> Option<AdminSession> {
    let token_hash = hash_token(token, master_key);
    let row: Option<(String, i64, String)> = sqlx::query_as(crate::db::q(
        "SELECT s.csrf, s.last_seen, u.role
         FROM admin_sessions s JOIN admin_users u ON u.username = s.username
         WHERE s.token_hash = ?",
    ))
    .bind(&token_hash)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let (csrf, last_seen, role) = row?;
    if now_ts() - last_seen > SESSION_TTL_SEC {
        let _ = sqlx::query(crate::db::q(
            "DELETE FROM admin_sessions WHERE token_hash = ?",
        ))
        .bind(&token_hash)
        .execute(pool)
        .await;
        return None;
    }
    let _ = sqlx::query(crate::db::q(
        "UPDATE admin_sessions SET last_seen = ? WHERE token_hash = ?",
    ))
    .bind(now_ts())
    .bind(&token_hash)
    .execute(pool)
    .await;
    let username_row: Option<(String,)> = sqlx::query_as(crate::db::q(
        "SELECT username FROM admin_sessions WHERE token_hash = ?",
    ))
    .bind(&token_hash)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    Some(AdminSession {
        csrf,
        username: username_row.map(|r| r.0).unwrap_or_default(),
        role,
    })
}

/// Supprime la session admin correspondant au jeton.
pub async fn remove_session(pool: &crate::db::DbPool, master_key: &[u8; 32], token: &str) {
    let _ = sqlx::query(crate::db::q(
        "DELETE FROM admin_sessions WHERE token_hash = ?",
    ))
    .bind(hash_token(token, master_key))
    .execute(pool)
    .await;
}

/// Invalide toutes les sessions d'un compte (rotation de mot de passe, 2FA)
pub async fn revoke_user_sessions(pool: &crate::db::DbPool, username: &str) {
    let _ = sqlx::query(crate::db::q(
        "DELETE FROM admin_sessions WHERE username = ?",
    ))
    .bind(username)
    .execute(pool)
    .await;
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
pub struct LandingSettingsForm {
    pub landing_enabled: Option<String>,
    pub landing_site_url: String,
    pub landing_site_label: String,
    pub info_enabled: Option<String>,
    pub info_title: String,
    pub info_intro: String,
    pub info_links: String,
    pub info_images: String,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct VoucherForm {
    pub duration_minutes: u32,
    pub max_devices: u32,
    pub expires_at: Option<String>,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct DeleteVoucherForm {
    pub code_hash: String,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct RevokeSessionForm {
    pub id: String,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct DeleteVoucherQuery {
    pub code_hash: Option<String>,
}

#[derive(Deserialize)]
pub struct RevokeSessionQuery {
    pub id: Option<String>,
}

#[derive(Deserialize)]
pub struct DeleteMacQuery {
    pub mac: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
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
pub struct AddUserForm {
    pub username: String,
    pub password: String,
    pub role: String,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct DeleteUserForm {
    pub username: String,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct ChangePasswordForm {
    pub current_password: String,
    pub new_password: String,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct TotpForm {
    pub action: String,
    pub username: String,
    pub secret: Option<String>,
    pub code: Option<String>,
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct PrivacyQuery {
    pub mac: Option<String>,
    pub format: Option<String>,
}

#[derive(Deserialize)]
pub struct PageQuery {
    pub page: Option<u32>,
}

pub const PAGE_SIZE: i64 = 50;

fn page_offset(page: u32) -> i64 {
    (page.max(1) as i64 - 1) * PAGE_SIZE
}

/// Barre de navigation de pagination (liens rel prev/next, sans JavaScript)
fn pager_html(base: &str, page: u32, has_more: bool) -> String {
    let prev = if page > 1 {
        format!(
            "<a href=\"{base}?page={}\" rel=\"prev\">← Page précédente</a>",
            page - 1
        )
    } else {
        String::new()
    };
    let next = if has_more {
        format!(
            "<a href=\"{base}?page={}\" rel=\"next\">Page suivante →</a>",
            page + 1
        )
    } else {
        String::new()
    };
    format!("<p>{prev} {next}</p>")
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/favicon.svg", get(crate::portal::favicon))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout))
        .route("/settings", post(save_settings))
        .route("/settings/landing", post(save_landing_settings))
        .route("/settings/apparence", post(save_appearance))
        .route("/constructeur", get(driver_page).post(save_driver))
        .route("/newsletter", get(newsletter_page))
        .route("/newsletter/reglages", post(save_newsletter_settings))
        .route("/newsletter/export.csv", get(newsletter_export))
        .route("/newsletter/delete", post(delete_newsletter_entry))
        .route("/vouchers", get(vouchers_page))
        .route("/vouchers", post(create_voucher))
        .route("/vouchers/delete", get(confirm_delete_voucher).post(delete_voucher))
        .route("/sessions", get(sessions_page))
        .route("/sessions/revoke", get(confirm_revoke_session).post(revoke_session))
        .route("/privacy", get(privacy_page))
        .route("/privacy/delete", get(confirm_delete_guest_data).post(delete_guest_data))
        .route("/audit", get(audit_page))
        .route("/users", get(users_page))
        .route("/users/add", post(add_user))
        .route("/users/delete", post(delete_user))
        .route("/users/password", post(change_own_password))
        .route("/users/totp", post(toggle_totp))
        .route("/metrics", get(metrics_endpoint))
        .route("/version", get(version_endpoint))
        .route("/healthz", get(healthz))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'"),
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
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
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

fn cookie_secure(state: &AppState, headers: &HeaderMap) -> bool {
    state.config.force_secure_cookies
        || (state.config.trust_proxy_headers
            && headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                == Some("https"))
}

fn session_cookie(token: &str, secure: bool) -> HeaderValue {
    let secure_flag = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "admin_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800{secure_flag}"
    ))
    .expect("cookie header valide")
}

fn expired_cookie(name: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    ))
    .expect("cookie header valide")
}

fn login_csrf_cookie(token: &str, secure: bool) -> HeaderValue {
    let secure_flag = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "login_csrf={token}; Path=/login; HttpOnly; SameSite=Strict{secure_flag}"
    ))
    .expect("cookie header valide")
}

fn redirect_login() -> Response {
    Redirect::to("/login").into_response()
}

fn html_error(status: StatusCode, title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="t-auto">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>{title} - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <main>
    <h1>{title}</h1>
    <div class="err" role="alert">{message}</div>
    <p><a href="/">Retour au tableau de bord</a> ou <a href="/login">se reconnecter</a>.</p>
  </main>
</body>
</html>"#
    );
    (status, Html(html)).into_response()
}

fn confirm_page(
    action: &str,
    title: &str,
    warning: &str,
    csrf: &str,
    hidden: &[(&str, &str)],
) -> Response {
    let hidden_html: String = hidden
        .iter()
        .map(|(name, value)| {
            format!(
                r#"<input type="hidden" name="{}" value="{}">"#,
                escape_html(name),
                escape_html(value)
            )
        })
        .collect();
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="t-auto">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>{title} - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>{title}</h1>
    <section>
      <div class="err" role="alert">{warning}</div>
      <form method="post" action="{action}">
        {hidden_html}
        <input type="hidden" name="_csrf" value="{csrf}">
        <button type="submit">Confirmer</button>
        <a href="/">Annuler</a>
      </form>
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html("admin", None, csrf),
    );
    Html(html).into_response()
}

async fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<AdminSession, Response> {
    let Some(token) = get_cookie(headers, "admin_session") else {
        return Err(redirect_login());
    };
    session_info(&state.pool, &state.config.master_key, &token)
        .await
        .ok_or_else(redirect_login)
}

/// Comme `require_auth`, mais exige le rôle `admin` (écriture).
async fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<AdminSession, Response> {
    let session = require_auth(state, headers).await?;
    if session.role != "admin" {
        return Err(html_error(
            StatusCode::FORBIDDEN,
            "Accès refusé",
            "Cette action requiert le rôle administrateur.",
        ));
    }
    Ok(session)
}

const BASE_STYLE: &str = r#"
  :root{--bg:#0b0f1a;--card:#111827;--text:#f8fafc;--muted:#cbd5e1;--border:#243044;--input:#0b0f1a;--th:#0d1322;--accent:#065f46;--link:#34d399;--err-bg:#450a0a;--err-text:#fecaca;--sidebar:#0d1322;--ok:#34d399}
  :root.t-light{--bg:#f1f5f9;--card:#ffffff;--text:#0f172a;--muted:#475569;--border:#d4dce6;--input:#ffffff;--th:#f1f5f9;--accent:#1d4ed8;--link:#1d4ed8;--err-bg:#fee2e2;--err-text:#991b1b;--sidebar:#ffffff;--ok:#047857}
  @media (prefers-color-scheme: light){:root.t-auto{--bg:#f1f5f9;--card:#ffffff;--text:#0f172a;--muted:#475569;--border:#d4dce6;--input:#ffffff;--th:#f1f5f9;--accent:#1d4ed8;--link:#1d4ed8;--err-bg:#fee2e2;--err-text:#991b1b;--sidebar:#ffffff;--ok:#047857}}
  *{box-sizing:border-box}
  body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);margin:0;line-height:1.5}
  .skip{position:absolute;left:-10000px;background:var(--accent);color:#fff;padding:.6rem 1rem;border-radius:0 0 8px 0;z-index:30;font-weight:600}
  .skip:focus{left:0}
  nav.sidenav{background:var(--sidebar);border-bottom:1px solid var(--border);padding:.6rem 1rem}
  .brand{font-weight:700;font-size:1.05rem;margin:0 0 .6rem;display:flex;gap:.55rem;align-items:center}
  .brand .logo{border-radius:6px;flex-shrink:0}
  nav.sidenav ul{list-style:none;margin:0;padding:0;display:flex;gap:.25rem;overflow-x:auto}
  nav.sidenav a{color:var(--link);text-decoration:none;font-weight:600;padding:.45rem .75rem;border-radius:8px;white-space:nowrap;display:block}
  nav.sidenav a:hover{background:var(--th)}
  nav.sidenav a[aria-current="page"]{background:var(--accent);color:#fff}
  .side-actions{margin-top:.6rem}
  nav.sidenav form{display:inline;margin:0}
  .link-btn{background:none;border:0;color:var(--link);font:inherit;font-weight:600;padding:.45rem .75rem;border-radius:8px;cursor:pointer;display:block}
  .link-btn:hover{background:var(--th)}
  main{max-width:1100px;margin:0 auto;padding:1.25rem}
  section{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:1.5rem;margin-bottom:1.25rem}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:1rem;background:none;border:0;border-radius:0;padding:0;margin-bottom:1.25rem}
  .stat{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:1.1rem 1.25rem;margin:0}
  .stat .num{font-size:2.1rem;font-weight:800;line-height:1.2;margin:0}
  .stat .lbl{color:var(--muted);margin:.2rem 0 0}
  .badge-ok{color:var(--ok)}
  .badge-err{color:var(--err-text)}
  .chart{display:flex;align-items:flex-end;gap:.5rem;height:170px;margin-top:1rem}
  .chart .bar{flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;height:100%;min-width:0}
  .chart .fill{width:72%;max-width:3rem;display:flex;flex-direction:column;justify-content:flex-end;border-radius:4px 4px 0 0;overflow:hidden;min-height:2px}
  .chart .seg{display:block;width:100%}
  .seg-v{background:var(--accent)}
  .seg-p{background:var(--ok)}
  .seg-a{background:var(--muted)}
  .chart .val{font-size:.8rem;font-weight:600;margin-bottom:.25rem}
  .chart .day{font-size:.75rem;color:var(--muted);margin-top:.4rem;white-space:nowrap}
  .legend{display:flex;flex-wrap:wrap;gap:.4rem 1.1rem;list-style:none;padding:0;margin:.6rem 0 0;font-size:.85rem;color:var(--muted)}
  .legend .puce{display:inline-block;width:.8rem;height:.8rem;border-radius:3px;margin-right:.35rem;vertical-align:-1px}
  .p-v{background:var(--accent)}
  .p-p{background:var(--ok)}
  .p-a{background:var(--muted)}
  .periode-form{display:flex;gap:.6rem;align-items:flex-end;margin-top:.75rem;max-width:24rem}
  .periode-form label{margin:0}
  .periode-form select{margin-top:0}
  .periode-form button{padding:.5rem .9rem}
  .sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  label{display:block;font-weight:600;margin-top:.85rem}
  .hint{color:var(--muted);font-size:.85rem;margin:.25rem 0 0}
  input,textarea,select{width:100%;padding:.6rem;margin-top:.3rem;background:var(--input);color:var(--text);border:1px solid var(--border);border-radius:6px;font-size:1rem}
  input[type=color]{height:2.75rem;padding:.2rem}
  button{padding:.65rem 1.3rem;background:var(--accent);color:#fff;border:0;border-radius:8px;font-weight:600;cursor:pointer}
  fieldset{border:1px solid var(--border);border-radius:8px;margin:1rem 0;padding:.75rem 1rem}
  legend{font-weight:600;padding:0 .4rem}
  label.chk{display:flex;gap:.6rem;align-items:flex-start;font-weight:400;margin-top:.85rem;cursor:pointer;line-height:1.4}
  label.chk input{width:1.1rem;height:1.1rem;margin-top:.15rem;flex-shrink:0}
  code{background:var(--input);border:1px solid var(--border);border-radius:4px;padding:.05rem .3rem;font-size:.85rem}
  table{width:100%;border-collapse:collapse;margin-top:1rem;font-size:.9rem}
  th,td{border:1px solid var(--border);padding:.55rem .6rem;text-align:left}
  th{background:var(--th)}
  nav.sidenav a:focus-visible,main a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,.link-btn:focus-visible{outline:2px solid var(--link);outline-offset:2px}
  .err{background:var(--err-bg);color:var(--err-text);padding:.75rem;border-radius:8px;margin-bottom:1rem;font-size:.9rem}
  @media (min-width:1000px){
    nav.sidenav{position:fixed;top:0;left:0;bottom:0;width:235px;border-right:1px solid var(--border);border-bottom:0;padding:1.25rem .75rem;overflow-y:auto;display:flex;flex-direction:column}
    nav.sidenav ul{flex-direction:column;overflow:visible}
    .side-actions{margin-top:auto}
    main{margin-left:235px;padding:2rem}
  }
"#;

fn nav_html(role: &str, active: Option<&str>, csrf: &str) -> String {
    let users_label = if role == "admin" {
        "Utilisateurs"
    } else {
        "Mon compte"
    };
    let items = [
        ("Tableau de bord", "/", "dashboard"),
        ("Vouchers", "/vouchers", "vouchers"),
        ("Sessions", "/sessions", "sessions"),
        ("Constructeur", "/constructeur", "constructeur"),
        ("Newsletter", "/newsletter", "newsletter"),
        ("RGPD", "/privacy", "privacy"),
        ("Audit", "/audit", "audit"),
        (users_label, "/users", "users"),
    ];
    let links: String = items
        .iter()
        .map(|(label, href, id)| {
            let current = if active == Some(id) {
                " aria-current=\"page\""
            } else {
                ""
            };
            format!(r#"<li><a href="{href}"{current}>{label}</a></li>"#)
        })
        .collect();
    format!(
        r##"<nav class="sidenav" aria-label="Navigation principale">
  <p class="brand"><svg class="logo" width="22" height="22" viewBox="0 0 512 512" aria-hidden="true" focusable="false"><rect width="512" height="512" rx="112" fill="#0b0f1a"/><g fill="none" stroke="#34d399" stroke-width="34" stroke-linecap="round"><path d="M126 242a182 182 0 0 1 260 0"/><path d="M178 300a110 110 0 0 1 156 0"/></g><circle cx="256" cy="366" r="32" fill="#34d399"/></svg>Portail Wi-Fi</p>
  <ul>{links}</ul>
  <div class="side-actions">
    <form method="post" action="/logout">
      <input type="hidden" name="_csrf" value="{csrf}">
      <button type="submit" class="link-btn">Déconnexion</button>
    </form>
  </div>
</nav>"##
    )
}

async fn admin_theme_class(pool: &crate::db::DbPool) -> String {
    match crate::db::get_setting(pool, "admin_theme").await.as_deref() {
        Some("light") => "t-light".to_string(),
        Some("dark") => "t-dark".to_string(),
        _ => "t-auto".to_string(),
    }
}

async fn login_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let authenticated = match get_cookie(&headers, "admin_session") {
        Some(t) => session_info(&state.pool, &state.config.master_key, &t)
            .await
            .is_some(),
        None => false,
    };
    if authenticated {
        return Redirect::to("/").into_response();
    }
    let token = generate_session_token();
    let secure = cookie_secure(&state, &headers);
    let theme_class = admin_theme_class(&state.pool).await;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Connexion - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <main>
    <h1>Administration Portail</h1>
    <form method="post" action="/login">
      <input type="hidden" name="_csrf" value="{token}">
      <label for="user">Identifiant</label>
      <input id="user" type="text" name="username" required autocomplete="username">
      <label for="pwd">Mot de passe</label>
      <input id="pwd" type="password" name="password" required autocomplete="current-password">
      <label for="totp">Code 2FA (si activé sur votre compte)</label>
      <input id="totp" type="text" name="totp_code" inputmode="numeric" maxlength="6" autocomplete="one-time-code">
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
    let ip = client_ip(&headers, addr, state.config.trust_proxy_headers);
    let hits = crate::db::rate_limit_hit(
        &state.pool,
        "admin-login",
        &ip,
        crate::db::RATE_LIMIT_WINDOW_SEC,
    )
    .await;
    if hits > 10 {
        return html_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Trop de tentatives",
            "Réessayez dans une minute.",
        );
    }
    if hits == 6 {
        crate::notify::send_webhook(
            state.config.webhook_url.as_deref(),
            state.config.webhook_token.as_deref(),
            "login_failed_burst",
            serde_json::json!({"ip": ip}),
        )
        .await;
    }
    let Some(csrf_cookie) = get_cookie(&headers, "login_csrf") else {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF manquant : rechargez la page et réessayez.",
        );
    };
    if !constant_time_eq(&csrf_cookie, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    let user_row: Option<(String, String, Option<String>)> = sqlx::query_as(crate::db::q(
        "SELECT password_hash, role, totp_secret FROM admin_users WHERE username = ?",
    ))
    .bind(&form.username)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    let Some((password_hash, _role, totp_secret)) = user_row else {
        log_event(
            &state.pool,
            state.syslog.as_ref(),
            &form.username,
            "login_failed",
            &format!("ip={ip} inconnu"),
        )
        .await;
        state.metrics.admin_login_failed();
        return html_error(
            StatusCode::UNAUTHORIZED,
            "Connexion refusée",
            "Identifiants invalides.",
        );
    };
    if !verify_password(&form.password, &password_hash) {
        log_event(
            &state.pool,
            state.syslog.as_ref(),
            &form.username,
            "login_failed",
            &format!("ip={ip} mot_de_passe"),
        )
        .await;
        state.metrics.admin_login_failed();
        return html_error(
            StatusCode::UNAUTHORIZED,
            "Connexion refusée",
            "Identifiants invalides.",
        );
    }
    if let Some(encrypted_secret) = &totp_secret {
        let Ok(secret) = crate::crypto::decrypt_secret(encrypted_secret, &state.config.master_key)
        else {
            error!("Secret TOTP illisible pour {}", form.username);
            return html_error(
                StatusCode::UNAUTHORIZED,
                "Connexion refusée",
                "Erreur de vérification 2FA.",
            );
        };
        let code = form.totp_code.as_deref().unwrap_or("");
        let Some(totp_counter) = crate::crypto::verify_totp_counter(&secret, code, now_ts()) else {
            log_event(
                &state.pool,
                state.syslog.as_ref(),
                &form.username,
                "login_failed",
                &format!("ip={ip} totp"),
            )
            .await;
            state.metrics.admin_login_failed();
            return html_error(
                StatusCode::UNAUTHORIZED,
                "Connexion refusée",
                "Code 2FA invalide ou manquant.",
            );
        };
        let last_used: Option<(Option<i64>,)> = sqlx::query_as(crate::db::q(
            "SELECT totp_last_used FROM admin_users WHERE username = ?",
        ))
        .bind(&form.username)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
        if last_used.and_then(|r| r.0) == Some(totp_counter) {
            log_event(
                &state.pool,
                state.syslog.as_ref(),
                &form.username,
                "login_failed",
                &format!("ip={ip} totp_rejeu"),
            )
            .await;
            state.metrics.admin_login_failed();
            return html_error(
                StatusCode::UNAUTHORIZED,
                "Connexion refusée",
                "Code 2FA déjà utilisé : attendez le prochain code.",
            );
        }
        let _ = sqlx::query(crate::db::q(
            "UPDATE admin_users SET totp_last_used = ? WHERE username = ?",
        ))
        .bind(totp_counter)
        .bind(&form.username)
        .execute(&state.pool)
        .await;
    }
    let _ = sqlx::query(crate::db::q(
        "UPDATE admin_users SET last_login = ? WHERE username = ?",
    ))
    .bind(now_ts())
    .bind(&form.username)
    .execute(&state.pool)
    .await;
    let (token, _) =
        match create_session(&state.pool, &state.config.master_key, &form.username).await {
            Ok(t) => t,
            Err(e) => {
                error!(error = %e, "Échec de création de session admin");
                return html_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Erreur interne",
                    "Création de session impossible.",
                );
            }
        };
    let secure = cookie_secure(&state, &headers);
    state.metrics.admin_login_ok();
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &form.username,
        "login",
        &format!("ip={ip}"),
    )
    .await;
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
    let Some(session) = session_info(&state.pool, &state.config.master_key, &token).await else {
        return redirect_login();
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    remove_session(&state.pool, &state.config.master_key, &token).await;
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "logout",
        "",
    )
    .await;
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, expired_cookie("admin_session"));
    resp
}

/// Formate un timestamp Unix en date française lisible (UTC) : « 16/12/2026 à 14h05 (UTC) ».
fn fmt_fr_ts(ts: i64) -> String {
    let (y, m, d) = crate::db::civil_from_days(ts.div_euclid(86_400));
    let secs = ts.rem_euclid(86_400);
    format!(
        "{d:02}/{m:02}/{y:04} à {:02}h{:02} (UTC)",
        secs / 3600,
        (secs % 3600) / 60
    )
}

#[derive(Deserialize)]
struct DashboardQuery {
    periode: Option<String>,
}

async fn dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<DashboardQuery>,
) -> Response {
    let session = match require_auth(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let title = escape_html(
        &get_setting(&state.pool, "portal_title")
            .await
            .unwrap_or_default(),
    );
    let subtitle = escape_html(
        &get_setting(&state.pool, "portal_subtitle")
            .await
            .unwrap_or_default(),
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
    let color = escape_html(
        &get_setting(&state.pool, "primary_color")
            .await
            .unwrap_or_else(|| "#1d4ed8".into()),
    );
    let rgpd = escape_html(
        &get_setting(&state.pool, "rgpd_notice")
            .await
            .unwrap_or_default(),
    );
    let dur = escape_html(
        &get_setting(&state.pool, "default_duration_min")
            .await
            .unwrap_or_else(|| "120".into()),
    );

    let landing_enabled =
        get_setting(&state.pool, "landing_enabled").await.as_deref() == Some("true");
    let landing_url = escape_html(
        &get_setting(&state.pool, "landing_site_url")
            .await
            .unwrap_or_default(),
    );
    let landing_label = escape_html(
        &get_setting(&state.pool, "landing_site_label")
            .await
            .unwrap_or_default(),
    );
    let info_enabled = get_setting(&state.pool, "info_enabled").await.as_deref() == Some("true");
    let info_title = escape_html(
        &get_setting(&state.pool, "info_title")
            .await
            .unwrap_or_default(),
    );
    let info_intro = escape_html(
        &get_setting(&state.pool, "info_intro")
            .await
            .unwrap_or_default(),
    );
    let entries_to_text = |raw: &str| -> String {
        crate::portal::parse_info_json(raw)
            .iter()
            .map(|e| format!("{} | {}", e.label, e.url))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let info_links = escape_html(&entries_to_text(
        &get_setting(&state.pool, "info_links")
            .await
            .unwrap_or_default(),
    ));
    let info_images = escape_html(&entries_to_text(
        &get_setting(&state.pool, "info_images")
            .await
            .unwrap_or_default(),
    ));

    let sel_light = if theme == "light" { "selected" } else { "" };
    let sel_dark = if theme == "dark" { "selected" } else { "" };

    let active_sessions: i64 = sqlx::query_scalar(crate::db::q(
        "SELECT COUNT(*) FROM sessions WHERE expires_at > ?",
    ))
    .bind(now_ts())
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);

    let driver_degraded = {
        let h = state
            .driver_health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        h.degraded()
    };
    let vouchers_actifs: i64 = sqlx::query_scalar(crate::db::q(
        "SELECT COUNT(*) FROM vouchers WHERE (expires_at IS NULL OR expires_at > ?) AND used_count < max_devices",
    ))
    .bind(now_ts())
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);

    let now = now_ts();
    let today = now.div_euclid(86_400);
    let connexions_24h: i64 = sqlx::query_scalar(crate::db::q(
        "SELECT COUNT(*) FROM sessions WHERE authorized_at >= ?",
    ))
    .bind(now - 86_400)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);

    let (n_buckets, bucket_sec, first_bucket, bucket_div, hint_periode) = match q.periode.as_deref()
    {
        Some("24h") => (
            24usize,
            3_600i64,
            now.div_euclid(3_600) - 23,
            3_600i64,
            "Nombre de connexions par heure sur les 24 dernières heures (heures UTC).",
        ),
        Some("30j") => (
            30,
            86_400,
            today - 29,
            86_400,
            "Nombre de connexions par jour sur les 30 derniers jours (heures UTC).",
        ),
        _ => (
            7,
            86_400,
            today - 6,
            86_400,
            "Nombre de connexions par jour sur les 7 derniers jours (heures UTC).",
        ),
    };
    let start_ts = first_bucket * bucket_sec;

    let series: Vec<(i64, String, i64)> = if bucket_div == 3_600 {
        sqlx::query_as(crate::db::q(
            "SELECT (authorized_at / 3600) AS creneau, auth_method, COUNT(*)
             FROM sessions WHERE authorized_at >= ?
             GROUP BY (authorized_at / 3600), auth_method
             ORDER BY (authorized_at / 3600), auth_method",
        ))
        .bind(start_ts)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
    } else {
        sqlx::query_as(crate::db::q(
            "SELECT (authorized_at / 86400) AS creneau, auth_method, COUNT(*)
             FROM sessions WHERE authorized_at >= ?
             GROUP BY (authorized_at / 86400), auth_method
             ORDER BY (authorized_at / 86400), auth_method",
        ))
        .bind(start_ts)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
    };

    let mut chart_bars = String::new();
    let chart_resume: String;
    {
        let mut counts: std::collections::BTreeMap<i64, [i64; 3]> =
            std::collections::BTreeMap::new();
        for (creneau, methode, n) in series {
            let idx = match methode.as_str() {
                "voucher" => 0,
                "password" => 1,
                _ => 2,
            };
            counts.entry(creneau).or_insert([0; 3])[idx] += n;
        }
        let creneaux: Vec<i64> = (first_bucket..first_bucket + n_buckets as i64).collect();
        let max = creneaux
            .iter()
            .filter_map(|b| counts.get(b))
            .map(|c| c[0] + c[1] + c[2])
            .max()
            .unwrap_or(0);
        let labels: Vec<String> = creneaux
            .iter()
            .map(|b| {
                if bucket_div == 3_600 {
                    format!("{}h", b.rem_euclid(24))
                } else {
                    let (_, mois, jour) = crate::db::civil_from_days(*b);
                    format!("{jour:02}/{mois:02}")
                }
            })
            .collect();
        chart_resume = creneaux
            .iter()
            .zip(&labels)
            .map(|(b, l)| {
                let total = counts.get(b).map_or(0, |c| c[0] + c[1] + c[2]);
                format!("{l} : {total}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        for (b, label) in creneaux.iter().zip(&labels) {
            let (v, p, a) = counts.get(b).map_or((0, 0, 0), |c| (c[0], c[1], c[2]));
            let total = v + p + a;
            let pct = if max > 0 && total > 0 {
                (total * 100 / max).max(2)
            } else {
                0
            };
            let (hv, hp, ha) = if total > 0 {
                (v * 100 / total, p * 100 / total, a * 100 / total)
            } else {
                (0, 0, 0)
            };
            chart_bars.push_str(&format!(
                r#"<div class="bar"><span class="val">{total}</span><div class="fill" style="height:{pct}%" aria-hidden="true"><span class="seg seg-v" style="height:{hv}%"></span><span class="seg seg-p" style="height:{hp}%"></span><span class="seg seg-a" style="height:{ha}%"></span></div><span class="day">{label}</span></div>"#,
            ));
        }
    }

    let method_rows: Vec<(String, i64)> = sqlx::query_as(crate::db::q(
        "SELECT auth_method, COUNT(*) AS connexions
         FROM sessions WHERE authorized_at >= ?
         GROUP BY auth_method ORDER BY COUNT(*) DESC",
    ))
    .bind(start_ts)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let mut method_html = String::new();
    for (methode, n) in &method_rows {
        let libelle = match methode.as_str() {
            "voucher" => "Bon (voucher)",
            "password" => "Mot de passe",
            other => other,
        };
        method_html.push_str(&format!(
            r#"<tr><td>{libelle}</td><td>{n}</td></tr>"#,
            libelle = escape_html(libelle),
        ));
    }
    if method_html.is_empty() {
        method_html = "<tr><td colspan=\"2\">Aucune connexion sur la période.</td></tr>".into();
    }

    let top_rows: Vec<(String, i64, i64)> = sqlx::query_as(crate::db::q(
        "SELECT client_mac, COUNT(*) AS connexions, MAX(authorized_at)
         FROM sessions GROUP BY client_mac
         ORDER BY connexions DESC, MAX(authorized_at) DESC LIMIT 10",
    ))
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let mut top_html = String::new();
    for (mac, connexions, last) in &top_rows {
        top_html.push_str(&format!(
            r#"<tr><td>{mac}</td><td>{connexions}</td><td>{last_fr}</td></tr>"#,
            mac = escape_html(mac),
            last_fr = fmt_fr_ts(*last),
        ));
    }
    if top_html.is_empty() {
        top_html = "<tr><td colspan=\"3\">Aucune connexion enregistrée.</td></tr>".into();
    }

    let (driver_num, driver_lbl, driver_class) = match (&state.driver, driver_degraded) {
        (None, _) => (
            "—".to_string(),
            "Mode DRY-RUN (contrôleur non configuré)".to_string(),
            String::new(),
        ),
        (Some(_), false) => (
            "OK".to_string(),
            "Contrôleur Wi-Fi opérationnel".to_string(),
            "badge-ok".to_string(),
        ),
        (Some(_), true) => {
            let pending: i64 = sqlx::query_scalar(crate::db::q(
                "SELECT COUNT(*) FROM pending_authorizations WHERE expires_at > ?",
            ))
            .bind(now_ts())
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
            (
                pending.to_string(),
                "Autorisation(s) en attente — contrôleur en échec, reprise automatique".to_string(),
                "badge-err".to_string(),
            )
        }
    };

    let theme_class = admin_theme_class(&state.pool).await;
    let admin_theme = crate::db::get_setting(&state.pool, "admin_theme")
        .await
        .unwrap_or_default();
    let sel_adm_auto = if admin_theme != "dark" && admin_theme != "light" {
        "selected"
    } else {
        ""
    };
    let sel_adm_dark = if admin_theme == "dark" {
        "selected"
    } else {
        ""
    };
    let sel_adm_light = if admin_theme == "light" {
        "selected"
    } else {
        ""
    };
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Admin - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>Administration Portail</h1>
    <section class="stats" aria-label="Vue d'ensemble">
      <div class="stat">
        <p class="num">{active_sessions}</p>
        <p class="lbl">Sessions invités actives</p>
      </div>
      <div class="stat">
        <p class="num">{vouchers_actifs}</p>
        <p class="lbl">Vouchers actifs</p>
      </div>
      <div class="stat">
        <p class="num {driver_class}">{driver_num}</p>
        <p class="lbl">{driver_lbl}</p>
      </div>
      <div class="stat">
        <p class="num">{connexions_24h}</p>
        <p class="lbl">Connexions (24 h)</p>
      </div>
    </section>

    <section aria-labelledby="act-titre">
      <h2 id="act-titre">Activité des connexions</h2>
      <form method="get" action="/" class="periode-form">
        <label for="f_periode">Période</label>
        <select id="f_periode" name="periode">
          <option value="24h" {sel_p24}>24 heures</option>
          <option value="7j" {sel_p7}>7 jours</option>
          <option value="30j" {sel_p30}>30 jours</option>
        </select>
        <button type="submit">Appliquer</button>
      </form>
      <p class="hint">{hint_periode}</p>
      <p class="sr-only">Détail des connexions par créneau : {chart_resume}.</p>
      <ul class="legend">
        <li><span class="puce p-v" aria-hidden="true"></span>Bon (voucher)</li>
        <li><span class="puce p-p" aria-hidden="true"></span>Mot de passe</li>
        <li><span class="puce p-a" aria-hidden="true"></span>Autre</li>
      </ul>
      <div class="chart">
        {chart_bars}
      </div>
      <h3>Répartition par méthode d'authentification</h3>
      <table>
        <caption>Connexions par méthode d'authentification sur la période</caption>
        <thead><tr><th scope="col">Méthode</th><th scope="col">Connexions</th></tr></thead>
        <tbody>{method_rows}</tbody>
      </table>
    </section>

    <section aria-labelledby="top-titre">
      <h2 id="top-titre">Top clients</h2>
      <p class="hint">Appareils ayant cumulé le plus de connexions, toutes sessions confondues.</p>
      <table>
        <caption>10 appareils les plus connectés</caption>
        <thead><tr><th scope="col">Appareil (adresse MAC)</th><th scope="col">Connexions</th><th scope="col">Dernière connexion</th></tr></thead>
        <tbody>{top_rows}</tbody>
      </table>
    </section>

    <section>
      <h2>Générer un Bon (Voucher)</h2>
      <form method="post" action="/vouchers">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <label for="v_dur">Durée (minutes)</label>
        <input id="v_dur" type="number" name="duration_minutes" value="120" required>
        <label for="v_dev">Appareils max</label>
        <input id="v_dev" type="number" name="max_devices" value="1" required>
        <label for="v_exp">Expire le (optionnel)</label>
        <input id="v_exp" type="datetime-local" name="expires_at" aria-describedby="v_exp_hint">
        <p id="v_exp_hint">Au-delà de cette date, le bon est refusé même s'il reste des appareils disponibles.</p>
        <button type="submit">Créer un voucher</button>
      </form>
    </section>

    <section>
      <h2>Personnalisation &amp; Mot de passe invité</h2>
      <form method="post" action="/settings">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <label for="p_title">Titre</label>
        <input id="p_title" type="text" name="portal_title" value="{title}">
        <label for="p_sub">Sous-titre</label>
        <input id="p_sub" type="text" name="portal_subtitle" value="{subtitle}">
        <label for="p_theme">Thème du portail</label>
        <select id="p_theme" name="portal_theme">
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
      <h2>Page d'accueil connecté &amp; Infos établissement</h2>
      <form method="post" action="/settings/landing">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <fieldset>
          <legend>Écran de choix après connexion</legend>
          <label class="chk"><input type="checkbox" name="landing_enabled" value="true" {chk_landing}> Afficher un écran de choix après l'authentification (sinon redirection directe)</label>
          <label for="l_url">URL du site de l'établissement (optionnel, http/https)</label>
          <input id="l_url" type="url" name="landing_site_url" value="{landing_url}" maxlength="500" placeholder="https://mon-etablissement.fr">
          <label for="l_label">Libellé du bouton du site (optionnel)</label>
          <input id="l_label" type="text" name="landing_site_label" value="{landing_label}" maxlength="100" placeholder="Site de l'établissement">
        </fieldset>
        <fieldset>
          <legend>Page « Informations &amp; activités »</legend>
          <label class="chk"><input type="checkbox" name="info_enabled" value="true" {chk_info}> Publier la page d'informations (lien proposé sur l'écran de choix)</label>
          <label for="i_title">Titre de la page</label>
          <input id="i_title" type="text" name="info_title" value="{info_title}" maxlength="200">
          <label for="i_intro">Texte de présentation (2000 caractères max)</label>
          <textarea id="i_intro" name="info_intro" rows="4" maxlength="2000">{info_intro}</textarea>
          <label for="i_links">Liens utiles (une ligne par lien : <code>Libellé | https://exemple.fr</code>, 10 max — vidéos et musiques : liens externes)</label>
          <textarea id="i_links" name="info_links" rows="4" placeholder="Notre chaîne YouTube | https://www.youtube.com/@exemple">{info_links}</textarea>
          <label for="i_images">Images (une ligne par image : <code>Description | https://exemple.fr/photo.jpg</code>, 10 max, hébergées sur vos propres serveurs)</label>
          <textarea id="i_images" name="info_images" rows="4" placeholder="La piscine | https://mon-etablissement.fr/piscine.jpg">{info_images}</textarea>
        </fieldset>
        <button type="submit">Enregistrer</button>
      </form>
    </section>

    <section>
      <h2>Apparence de l'administration</h2>
      <form method="post" action="/settings/apparence">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <label for="a_theme">Thème de l'interface d'administration</label>
        <select id="a_theme" name="admin_theme">
          <option value="auto" {sel_adm_auto}>Automatique (suit votre système)</option>
          <option value="dark" {sel_adm_dark}>Sombre</option>
          <option value="light" {sel_adm_light}>Clair</option>
        </select>
        <button type="submit">Enregistrer</button>
      </form>
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html(&session.role, Some("dashboard"), &session.csrf),
        session_csrf = session.csrf,
        driver_num = driver_num,
        driver_lbl = driver_lbl,
        driver_class = driver_class,
        vouchers_actifs = vouchers_actifs,
        connexions_24h = connexions_24h,
        chart_bars = chart_bars,
        chart_resume = chart_resume,
        method_rows = method_html,
        hint_periode = hint_periode,
        sel_p24 = if q.periode.as_deref() == Some("24h") {
            "selected"
        } else {
            ""
        },
        sel_p7 = if q.periode.as_deref() == Some("7j") || q.periode.is_none() {
            "selected"
        } else {
            ""
        },
        sel_p30 = if q.periode.as_deref() == Some("30j") {
            "selected"
        } else {
            ""
        },
        top_rows = top_html,
        chk_landing = if landing_enabled { "checked" } else { "" },
        landing_url = landing_url,
        landing_label = landing_label,
        chk_info = if info_enabled { "checked" } else { "" },
        info_title = info_title,
        info_intro = info_intro,
        info_links = info_links,
        info_images = info_images,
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

async fn fetch_sessions(
    pool: &crate::db::DbPool,
    mac: &str,
) -> Result<Vec<SessionRecord>, sqlx::Error> {
    let rows: Vec<(String, Option<String>, String, i64, i64)> = sqlx::query_as(crate::db::q(
        "SELECT client_mac, ap_mac, auth_method, authorized_at, expires_at
         FROM sessions WHERE client_mac = ? ORDER BY authorized_at DESC LIMIT 100",
    ))
    .bind(mac)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(client_mac, ap_mac, auth_method, authorized_at, expires_at)| SessionRecord {
                client_mac,
                ap_mac,
                auth_method,
                authorized_at,
                expires_at,
            },
        )
        .collect())
}

fn csv_escape(value: &str) -> String {
    let quoted = value.contains(',') || value.contains('"') || value.contains('\n');
    let formula = matches!(
        value.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    );
    if quoted || formula {
        let neutralized = if formula && !quoted {
            format!("'{value}")
        } else {
            value.to_string()
        };
        format!("\"{}\"", neutralized.replace('"', "\"\""))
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
    let session = match require_auth(&state, &headers).await {
        Ok(s) => s,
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
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/csv; charset=utf-8"),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_str(&format!(
                        "attachment; filename=\"gdpr-export-{safe_mac}.csv\""
                    ))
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

    let mac_display = mac
        .map(escape_html)
        .unwrap_or_else(|| "Aucune adresse MAC recherchée.".into());
    let mac_qs = mac.map(escape_html).unwrap_or_default();
    let count = sessions.len();

    let delete_form = match mac {
        Some(mac) => {
            let mac_hidden = escape_html(mac);
            format!(
                r#"<p><a href="/privacy/delete?mac={mac_hidden}">Effacer définitivement les données de cette MAC</a></p>"#
            )
        }
        None => String::new(),
    };

    let theme_class = admin_theme_class(&state.pool).await;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>RGPD - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>Données personnelles (RGPD)</h1>
    <p><a href="/">Retour au tableau de bord</a></p>

    <section>
      <h2>Rechercher</h2>
      <form method="get" action="/privacy">
        <label for="q_mac">Adresse MAC</label>
        <input id="q_mac" type="text" name="mac" placeholder="aa:bb:cc:dd:ee:ff" required aria-describedby="q_mac_hint">
        <p id="q_mac_hint">Format : aa:bb:cc:dd:ee:ff</p>
        <button type="submit">Rechercher</button>
      </form>
    </section>

    <section>
      <h2>Résultats</h2>
      <p>Recherche : <strong>{mac_display}</strong> — {count} enregistrement(s).</p>
      <table>
        <caption>100 dernières sessions de l'adresse MAC recherchée</caption>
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
</html>"#,
        nav = nav_html(&session.role, Some("privacy"), &session.csrf),
    );
    Html(html).into_response()
}

async fn vouchers_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let session = match require_auth(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let page = q.page.unwrap_or(1).max(1);
    let total: i64 = sqlx::query_scalar(crate::db::q("SELECT COUNT(*) FROM vouchers"))
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);

    type VoucherRow = (String, String, i64, i64, i64, Option<i64>, i64);
    let rows: Vec<VoucherRow> = sqlx::query_as(
        crate::db::q("SELECT code_hash, code_prefix, duration_minutes, max_devices, used_count, expires_at, created_at
         FROM vouchers ORDER BY created_at DESC LIMIT ? OFFSET ?"),
    )
    .bind(PAGE_SIZE)
    .bind(page_offset(page))
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let mut rows_html = String::new();
    for (code_hash, prefix, dur, max_dev, used, exp, created) in &rows {
        let expired = exp.map(|e| e <= now_ts()).unwrap_or(false);
        let status = if expired {
            "expiré"
        } else if used >= max_dev {
            "épuisé"
        } else {
            "actif"
        };
        let exp_display = exp.map(|e| e.to_string()).unwrap_or_else(|| "—".into());
        rows_html.push_str(&format!(
            r#"<tr><td>{prefix}…</td><td>{dur} min</td><td>{used}/{max_dev}</td><td>{exp_display}</td><td>{created}</td><td>{status}</td><td><a href="/vouchers/delete?code_hash={code_hash}">Supprimer</a></td></tr>"#,
        ));
    }
    if rows_html.is_empty() {
        rows_html = "<tr><td colspan=\"7\">Aucun voucher.</td></tr>".into();
    }
    let has_more = page_offset(page) + PAGE_SIZE < total;

    let theme_class = admin_theme_class(&state.pool).await;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Vouchers - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>Bons d'accès (Vouchers)</h1>
    <section>
      <table>
        <caption>Page {page} — {total} vouchers au total, du plus récent au plus ancien</caption>
        <thead><tr><th scope="col">Code</th><th scope="col">Durée</th><th scope="col">Utilisation</th><th scope="col">Expire à</th><th scope="col">Créé à</th><th scope="col">Statut</th><th scope="col">Action</th></tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
      {pager}
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html(&session.role, Some("vouchers"), &session.csrf),
        pager = pager_html("/vouchers", page, has_more),
    );
    Html(html).into_response()
}

async fn delete_voucher(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<DeleteVoucherForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    let res = sqlx::query(crate::db::q("DELETE FROM vouchers WHERE code_hash = ?"))
        .bind(&form.code_hash)
        .execute(&state.pool)
        .await;
    match res {
        Ok(r) if r.rows_affected() > 0 => {
            let prefix: String = form.code_hash.chars().take(4).collect();
            log_event(
                &state.pool,
                state.syslog.as_ref(),
                &session.username,
                "voucher_deleted",
                &format!("prefix={prefix}"),
            )
            .await;
            Redirect::to("/vouchers").into_response()
        }
        Ok(_) => html_error(
            StatusCode::NOT_FOUND,
            "Introuvable",
            "Voucher déjà supprimé ou inexistant.",
        ),
        Err(_) => html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Erreur serveur",
            "La suppression a échoué.",
        ),
    }
}

async fn sessions_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let session = match require_auth(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let page = q.page.unwrap_or(1).max(1);
    let total: i64 = sqlx::query_scalar(crate::db::q(
        "SELECT COUNT(*) FROM sessions WHERE expires_at > ?",
    ))
    .bind(now_ts())
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);

    let rows: Vec<(String, String, Option<String>, String, String, i64)> =
        sqlx::query_as(crate::db::q(
            "SELECT id, client_mac, ap_mac, site, auth_method, expires_at
         FROM sessions WHERE expires_at > ? ORDER BY authorized_at DESC LIMIT ? OFFSET ?",
        ))
        .bind(now_ts())
        .bind(PAGE_SIZE)
        .bind(page_offset(page))
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();

    let mut rows_html = String::new();
    for (id, mac, ap, site, method, exp) in &rows {
        rows_html.push_str(&format!(
            r#"<tr><td>{mac}</td><td>{ap}</td><td>{site}</td><td>{method}</td><td>{exp}</td><td><a href="/sessions/revoke?id={id}">Révoquer</a></td></tr>"#,
            mac = escape_html(mac),
            ap = escape_html(&ap.clone().unwrap_or_default()),
            site = escape_html(site),
            method = escape_html(method),
        ));
    }
    if rows_html.is_empty() {
        rows_html = "<tr><td colspan=\"6\">Aucune session active.</td></tr>".into();
    }
    let has_more = page_offset(page) + PAGE_SIZE < total;

    let theme_class = admin_theme_class(&state.pool).await;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Sessions - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>Sessions actives</h1>
    <section>
      <table>
        <caption>Page {page} — {total} sessions actives au total</caption>
        <thead><tr><th scope="col">Client MAC</th><th scope="col">AP</th><th scope="col">Site</th><th scope="col">Méthode</th><th scope="col">Expire à</th><th scope="col">Action</th></tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
      {pager}
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html(&session.role, Some("sessions"), &session.csrf),
        pager = pager_html("/sessions", page, has_more),
    );
    Html(html).into_response()
}

async fn revoke_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<RevokeSessionForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    let row: Option<(String, String)> = sqlx::query_as(crate::db::q(
        "SELECT client_mac, site FROM sessions WHERE id = ?",
    ))
    .bind(&form.id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let Some((mac, site)) = row else {
        return html_error(
            StatusCode::NOT_FOUND,
            "Introuvable",
            "Session déjà terminée ou inexistante.",
        );
    };

    if let Err(e) = sqlx::query(crate::db::q("DELETE FROM sessions WHERE id = ?"))
        .bind(&form.id)
        .execute(&state.pool)
        .await
    {
        error!(error = %e, "Échec de la suppression de la session en base");
    }

    if let Some(driver) = &state.driver {
        if !site.is_empty() {
            if let Err(e) = driver.revoke(&mac, &site).await {
                warn!(error = %e, mac = %mac, "Échec de la révocation côté contrôleur Wi-Fi");
            }
        }
    }

    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "session_revoked",
        &format!("mac={mac} site={site}"),
    )
    .await;
    Redirect::to("/sessions").into_response()
}

async fn audit_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let session = match require_auth(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let page = q.page.unwrap_or(1).max(1);
    let total: i64 = sqlx::query_scalar(crate::db::q("SELECT COUNT(*) FROM audit_log"))
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);

    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        crate::db::q("SELECT ts, actor, action, details FROM audit_log ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"),
    )
    .bind(PAGE_SIZE)
    .bind(page_offset(page))
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let mut rows_html = String::new();
    for (ts, actor, action, details) in &rows {
        rows_html.push_str(&format!(
            "<tr><td>{ts}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(actor),
            escape_html(action),
            escape_html(details)
        ));
    }
    if rows_html.is_empty() {
        rows_html = "<tr><td colspan=\"4\">Aucun événement.</td></tr>".into();
    }
    let has_more = page_offset(page) + PAGE_SIZE < total;

    let theme_class = admin_theme_class(&state.pool).await;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Audit - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>Journal d'audit</h1>
    <p>Événements paginés (horodatage Unix). Les mêmes événements sont émis dans les logs JSON et, si <code>SYSLOG_HOST</code> est défini, vers votre serveur syslog.</p>
    <section>
      <table>
        <caption>Page {page} — {total} événements au total</caption>
        <thead><tr><th scope="col">Horodatage</th><th scope="col">Acteur</th><th scope="col">Action</th><th scope="col">Détails</th></tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
      {pager}
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html(&session.role, Some("audit"), &session.csrf),
        pager = pager_html("/audit", page, has_more),
    );
    Html(html).into_response()
}

async fn delete_guest_data(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<DeleteMacForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    if !crate::portal::is_valid_mac(&form.mac) {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Adresse invalide",
            "L'adresse MAC saisie est invalide (format attendu : aa:bb:cc:dd:ee:ff).",
        );
    }
    let res = sqlx::query(crate::db::q("DELETE FROM sessions WHERE client_mac = ?"))
        .bind(&form.mac)
        .execute(&state.pool)
        .await;
    match res {
        Ok(r) => {
            log_event(
                &state.pool,
                state.syslog.as_ref(),
                &session.username,
                "gdpr_delete",
                &format!("mac={} sessions={}", form.mac, r.rows_affected()),
            )
            .await;
            Redirect::to(&format!("/privacy?mac={}", form.mac)).into_response()
        }
        Err(_) => html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Erreur serveur",
            "La suppression a échoué.",
        ),
    }
}

async fn save_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    let theme = match form.portal_theme.as_str() {
        "light" => "light",
        _ => "dark",
    };

    if form.portal_title.len() > 200
        || form.portal_subtitle.len() > 300
        || form.rgpd_notice.len() > 2000
    {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Titre (200), sous-titre (300) et mention RGPD (2000) : longueurs maximales dépassées.",
        );
    }

    {
        match contrast_ratio_vs_white(&form.primary_color) {
            Some(ratio) if ratio >= 4.5 => {}
            Some(ratio) => {
                return html_error(
                    StatusCode::BAD_REQUEST,
                    "Contraste insuffisant",
                    &format!(
                        "La couleur {} offre un contraste de {:.2}:1 avec le texte blanc des boutons \
                         (minimum WCAG 2.1 AA : 4.5:1). Choisissez une couleur plus foncée.",
                        escape_html(&form.primary_color),
                        ratio
                    ),
                );
            }
            None => {
                return html_error(
                    StatusCode::BAD_REQUEST,
                    "Couleur invalide",
                    "La couleur principale doit être au format #rrggbb.",
                );
            }
        }
    }

    for (key, value) in [
        ("portal_title", form.portal_title.as_str()),
        ("portal_subtitle", form.portal_subtitle.as_str()),
        ("portal_theme", theme),
        ("primary_color", form.primary_color.as_str()),
        ("rgpd_notice", form.rgpd_notice.as_str()),
        (
            "default_duration_min",
            &form.default_duration_min.to_string(),
        ),
    ] {
        if let Err(e) = set_setting(&state.pool, key, value).await {
            error!(setting = key, error = %e, "Échec de l'enregistrement du réglage");
        }
    }

    if let Some(pwd) = form.guest_password.filter(|s| !s.is_empty()) {
        if pwd.len() < 12 {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Requête invalide",
                "Le mot de passe invité doit contenir au moins 12 caractères.",
            );
        }
        if let Ok(hashed) = hash_password(&pwd) {
            if let Err(e) = set_setting(&state.pool, "guest_password_hash", &hashed).await {
                error!(error = %e, "Échec de l'enregistrement du mot de passe invité");
            }
        }
    }
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "settings_updated",
        "",
    )
    .await;
    Redirect::to("/").into_response()
}

async fn save_landing_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<LandingSettingsForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }

    if form.landing_site_url.len() > 500
        || form.landing_site_label.chars().count() > 100
        || form.info_title.chars().count() > 200
        || form.info_intro.chars().count() > 2000
    {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "URL du site (500 caractères), libellé (100), titre de la page d'infos (200) et texte de présentation (2000) : longueurs maximales dépassées.",
        );
    }

    let landing_url = form.landing_site_url.trim();
    if !landing_url.is_empty() && !crate::portal::validate_http_url(landing_url) {
        return html_error(
            StatusCode::BAD_REQUEST,
            "URL invalide",
            "L'URL du site de l'établissement doit commencer par http:// ou https://.",
        );
    }
    let info_links = match crate::portal::parse_info_entries(&form.info_links, 10) {
        Ok(entries) => serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into()),
        Err(msg) => {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Liens utiles invalides",
                &escape_html(&msg),
            );
        }
    };
    let info_images = match crate::portal::parse_info_entries(&form.info_images, 10) {
        Ok(entries) => serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into()),
        Err(msg) => {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Images invalides",
                &escape_html(&msg),
            );
        }
    };

    for (key, value) in [
        (
            "landing_enabled",
            if form.landing_enabled.as_deref() == Some("true") {
                "true"
            } else {
                "false"
            },
        ),
        ("landing_site_url", landing_url),
        ("landing_site_label", form.landing_site_label.trim()),
        (
            "info_enabled",
            if form.info_enabled.as_deref() == Some("true") {
                "true"
            } else {
                "false"
            },
        ),
        ("info_title", form.info_title.trim()),
        ("info_intro", form.info_intro.as_str()),
        ("info_links", info_links.as_str()),
        ("info_images", info_images.as_str()),
    ] {
        if let Err(e) = set_setting(&state.pool, key, value).await {
            error!(setting = key, error = %e, "Échec de l'enregistrement du réglage");
        }
    }

    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "settings_updated",
        "",
    )
    .await;
    Redirect::to("/").into_response()
}

#[derive(Deserialize)]
pub struct AppearanceForm {
    pub admin_theme: String,
    pub _csrf: String,
}

async fn save_appearance(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<AppearanceForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    let theme = match form.admin_theme.as_str() {
        "auto" | "dark" | "light" => form.admin_theme.as_str(),
        _ => {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Requête invalide",
                "Le thème doit valoir auto, dark ou light.",
            );
        }
    };
    if let Err(e) = set_setting(&state.pool, "admin_theme", theme).await {
        error!(error = %e, "Échec de l'enregistrement du thème d'administration");
    }
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "settings_updated",
        "admin_theme",
    )
    .await;
    Redirect::to("/").into_response()
}

#[derive(Deserialize)]
pub struct DriverForm {
    pub driver: String,
    pub unifi_url: Option<String>,
    pub unifi_user: Option<String>,
    pub unifi_pass: Option<String>,
    pub unifi_is_os: Option<String>,
    pub unifi_insecure_tls: Option<String>,
    pub omada_url: Option<String>,
    pub omada_controller_id: Option<String>,
    pub omada_operator_name: Option<String>,
    pub omada_operator_password: Option<String>,
    pub omada_insecure_tls: Option<String>,
    pub meraki_api_key: Option<String>,
    pub meraki_network_id: Option<String>,
    pub meraki_ssid_number: Option<String>,
    pub meraki_base_url: Option<String>,
    pub mist_api_secret: Option<String>,
    pub mist_wlan_id: Option<String>,
    pub mist_portal_url: Option<String>,
    pub aruba_auth_url: Option<String>,
    pub radius_secret: Option<String>,
    pub radius_listen: Option<String>,
    pub huawei_ac_endpoint: Option<String>,
    pub huawei_secret: Option<String>,
    pub _csrf: String,
}

const DRIVER_NAMES: &[&str] = &[
    "none", "unifi", "omada", "meraki", "mist", "aruba", "catalyst", "huawei",
];

fn driver_option(driver: &str, current: &str) -> String {
    let label = match driver {
        "none" => "Aucun (mode DRY-RUN)",
        "unifi" => "Ubiquiti UniFi",
        "omada" => "TP-Link Omada",
        "meraki" => "Cisco Meraki",
        "mist" => "HPE Juniper Mist",
        "aruba" => "HPE Aruba",
        "catalyst" => "Cisco Catalyst 9800",
        _ => "Huawei",
    };
    let sel = if driver == current { " selected" } else { "" };
    format!(r#"<option value="{driver}"{sel}>{label}</option>"#)
}

fn field_input(
    id: &str,
    name: &str,
    label: &str,
    value: &str,
    hint: &str,
    input_type: &str,
) -> String {
    format!(
        r#"          <label for="{id}">{label}</label>
          <input id="{id}" type="{input_type}" name="{name}" value="{value}" aria-describedby="{id}_hint">
          <p class="hint" id="{id}_hint">{hint}</p>"#
    )
}

fn secret_input(id: &str, name: &str, label: &str, configured: bool) -> String {
    let hint = if configured {
        "Déjà configuré (chiffré en base) — laissez vide pour conserver la valeur actuelle."
    } else {
        "Non configuré."
    };
    format!(
        r#"          <label for="{id}">{label}</label>
          <input id="{id}" type="password" name="{name}" autocomplete="new-password" aria-describedby="{id}_hint">
          <p class="hint" id="{id}_hint">{hint}</p>"#
    )
}

fn checkbox_input(name: &str, label: &str, checked: bool) -> String {
    let chk = if checked { " checked" } else { "" };
    format!(
        r#"          <label class="chk"><input type="checkbox" name="{name}" value="true"{chk}> {label}</label>"#
    )
}

async fn driver_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.role != "admin" {
        return html_error(
            StatusCode::FORBIDDEN,
            "Accès refusé",
            "Seuls les administrateurs peuvent modifier la configuration du constructeur.",
        );
    }
    let theme_class = admin_theme_class(&state.pool).await;
    let active = state.config.driver.clone();

    let dec = |k: &str| {
        let pool = state.pool.clone();
        let key = k.to_string();
        let mk = state.config.master_key;
        async move {
            crate::db::get_setting_decrypted(&pool, &key, &mk)
                .await
                .unwrap_or_default()
        }
    };
    let plain = |k: &str| {
        let pool = state.pool.clone();
        let key = k.to_string();
        async move {
            crate::db::get_setting(&pool, &key)
                .await
                .unwrap_or_default()
        }
    };

    let (unifi_url, unifi_user, omada_url, omada_controller_id, omada_operator_name) = (
        dec("unifi_url").await,
        dec("unifi_user").await,
        dec("omada_url").await,
        dec("omada_controller_id").await,
        dec("omada_operator_name").await,
    );
    let (meraki_network_id, meraki_base_url, meraki_ssid_number_db) = (
        dec("meraki_network_id").await,
        dec("meraki_base_url").await,
        plain("meraki_ssid_number").await,
    );
    let (mist_wlan_id, mist_portal_url, aruba_auth_url, radius_listen, huawei_ac_endpoint) = (
        dec("mist_wlan_id").await,
        dec("mist_portal_url").await,
        dec("aruba_auth_url").await,
        plain("radius_listen").await,
        dec("huawei_ac_endpoint").await,
    );
    let has_unifi_pass = !dec("unifi_pass").await.is_empty();
    let has_omada_pass = !dec("omada_operator_password").await.is_empty();
    let has_meraki_key = !dec("meraki_api_key").await.is_empty();
    let has_mist_secret = !dec("mist_api_secret").await.is_empty();
    let has_radius_secret = !dec("radius_secret").await.is_empty();
    let has_huawei_secret = !dec("huawei_secret").await.is_empty();

    let unifi_is_os_db = plain("unifi_is_os").await;
    let unifi_insecure_tls_db = plain("unifi_insecure_tls").await;
    let omada_insecure_tls_db = plain("omada_insecure_tls").await;
    let parse_bool = |v: &str, default: bool| -> bool {
        match v {
            "true" => true,
            "false" => false,
            _ => default,
        }
    };
    let unifi_is_os_val = if unifi_is_os_db.is_empty() {
        state.config.unifi_is_os
    } else {
        parse_bool(&unifi_is_os_db, state.config.unifi_is_os)
    };
    let unifi_tls_val = if unifi_insecure_tls_db.is_empty() {
        state.config.unifi_insecure_tls
    } else {
        parse_bool(&unifi_insecure_tls_db, state.config.unifi_insecure_tls)
    };
    let omada_tls_val = if omada_insecure_tls_db.is_empty() {
        state.config.omada_insecure_tls
    } else {
        parse_bool(&omada_insecure_tls_db, state.config.omada_insecure_tls)
    };

    let options: String = DRIVER_NAMES
        .iter()
        .map(|d| driver_option(d, &active))
        .collect();
    let ssid_val = if meraki_ssid_number_db.is_empty() {
        state
            .config
            .meraki_ssid_number
            .map(|n| n.to_string())
            .unwrap_or_default()
    } else {
        meraki_ssid_number_db.clone()
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Constructeur - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>Constructeur Wi-Fi</h1>
    <section>
      <p>Constructeur actif : <strong>{active_label}</strong>. Après enregistrement, redémarrez le conteneur (<code>docker compose restart</code>) pour appliquer les changements.</p>
      <form method="post" action="/constructeur">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <label for="d_driver">Constructeur</label>
        <select id="d_driver" name="driver">{options}</select>
        <p class="hint">Les champs du constructeur non sélectionné sont ignorés. Les secrets sont chiffrés (AES-256-GCM) avant stockage en base et ne sont jamais réaffichés.</p>

        <fieldset>
          <legend>Ubiquiti UniFi</legend>
{f_unifi_url}
{f_unifi_user}
{f_unifi_pass}
{f_unifi_os}
{f_unifi_tls}
        </fieldset>

        <fieldset>
          <legend>TP-Link Omada</legend>
{f_omada_url}
{f_omada_id}
{f_omada_name}
{f_omada_pass}
{f_omada_tls}
        </fieldset>

        <fieldset>
          <legend>Cisco Meraki</legend>
{f_meraki_key}
{f_meraki_net}
{f_meraki_ssid}
{f_meraki_url}
        </fieldset>

        <fieldset>
          <legend>HPE Juniper Mist</legend>
{f_mist_secret}
{f_mist_wlan}
{f_mist_url}
        </fieldset>

        <fieldset>
          <legend>HPE Aruba (portail externe + RADIUS intégré)</legend>
{f_aruba_url}
        </fieldset>

        <fieldset>
          <legend>Cisco Catalyst 9800 (EWA + RADIUS intégré)</legend>
          <p class="hint">Aucun champ propre : le WLC envoie les requêtes RADIUS à ce portail (voir serveur RADIUS ci-dessous).</p>
        </fieldset>

        <fieldset>
          <legend>Huawei (Portal V2 + RADIUS intégré)</legend>
{f_huawei_ac}
{f_huawei_secret}
        </fieldset>

        <fieldset>
          <legend>Serveur RADIUS intégré (Aruba, Catalyst 9800, Huawei)</legend>
{f_radius_secret}
{f_radius_listen}
        </fieldset>

        <button type="submit">Enregistrer la configuration</button>
      </form>
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html(&session.role, Some("constructeur"), &session.csrf),
        session_csrf = session.csrf,
        active_label = escape_html(&active),
        options = options,
        f_unifi_url = field_input(
            "cu_url",
            "unifi_url",
            "URL du contrôleur (https://…)",
            &escape_html(&unifi_url),
            "Exemple : https://192.168.1.1",
            "url"
        ),
        f_unifi_user = field_input(
            "cu_user",
            "unifi_user",
            "Identifiant API",
            &escape_html(&unifi_user),
            "Compte local réservé à l'API.",
            "text"
        ),
        f_unifi_pass = secret_input("cu_pass", "unifi_pass", "Mot de passe API", has_unifi_pass),
        f_unifi_os = checkbox_input(
            "unifi_is_os",
            "UniFi Network (UniFi OS) — coché par défaut pour les contrôleurs récents",
            unifi_is_os_val
        ),
        f_unifi_tls = checkbox_input(
            "unifi_insecure_tls",
            "Ne pas valider le certificat TLS (test uniquement)",
            unifi_tls_val
        ),
        f_omada_url = field_input(
            "co_url",
            "omada_url",
            "URL du contrôleur (https://…)",
            &escape_html(&omada_url),
            "Exemple : https://omada.mon-reseau.fr",
            "url"
        ),
        f_omada_id = field_input(
            "co_id",
            "omada_controller_id",
            "Identifiant du contrôleur (omadacId)",
            &escape_html(&omada_controller_id),
            "Visible dans l'URL d'administration Omada.",
            "text"
        ),
        f_omada_name = field_input(
            "co_name",
            "omada_operator_name",
            "Nom du compte Hotspot Operator",
            &escape_html(&omada_operator_name),
            "Compte dédié au portail captif.",
            "text"
        ),
        f_omada_pass = secret_input(
            "co_pass",
            "omada_operator_password",
            "Mot de passe du Hotspot Operator",
            has_omada_pass
        ),
        f_omada_tls = checkbox_input(
            "omada_insecure_tls",
            "Ne pas valider le certificat TLS (test uniquement)",
            omada_tls_val
        ),
        f_meraki_key = secret_input("cm_key", "meraki_api_key", "Clé API", has_meraki_key),
        f_meraki_net = field_input(
            "cm_net",
            "meraki_network_id",
            "Identifiant du réseau",
            &escape_html(&meraki_network_id),
            "Tableau de bord Meraki → Réseau.",
            "text"
        ),
        f_meraki_ssid = field_input(
            "cm_ssid",
            "meraki_ssid_number",
            "Numéro du SSID (0 à 14)",
            &escape_html(&ssid_val),
            "Le SSID doit être en mode « Click-through ».",
            "number"
        ),
        f_meraki_url = field_input(
            "cm_url",
            "meraki_base_url",
            "URL de l'API (optionnel)",
            &escape_html(&meraki_base_url),
            "Par défaut : https://api.meraki.com/api/v1",
            "url"
        ),
        f_mist_secret = secret_input(
            "ci_secret",
            "mist_api_secret",
            "Secret du portail captif",
            has_mist_secret
        ),
        f_mist_wlan = field_input(
            "ci_wlan",
            "mist_wlan_id",
            "Identifiant du WLAN",
            &escape_html(&mist_wlan_id),
            "Dashboard Mist → WLAN.",
            "text"
        ),
        f_mist_url = field_input(
            "ci_url",
            "mist_portal_url",
            "URL du portail Mist (optionnel)",
            &escape_html(&mist_portal_url),
            "Par défaut : https://portal.mist.com",
            "url"
        ),
        f_aruba_url = field_input(
            "ca_url",
            "aruba_auth_url",
            "URL du portail externe Aruba (optionnel)",
            &escape_html(&aruba_auth_url),
            "Laisser vide pour utiliser securelogin.arubanetworks.com par défaut.",
            "url"
        ),
        f_huawei_ac = field_input(
            "ch_ac",
            "huawei_ac_endpoint",
            "Adresse de l'AC (ip:port)",
            &escape_html(&huawei_ac_endpoint),
            "Exemple : 192.168.1.2:2000 (port Portal V2).",
            "text"
        ),
        f_huawei_secret = secret_input(
            "ch_secret",
            "huawei_secret",
            "Secret partagé Portal V2",
            has_huawei_secret
        ),
        f_radius_secret = secret_input(
            "cr_secret",
            "radius_secret",
            "Secret RADIUS partagé",
            has_radius_secret
        ),
        f_radius_listen = field_input(
            "cr_listen",
            "radius_listen",
            "Écoute UDP RADIUS",
            &escape_html(&radius_listen),
            "Par défaut : 0.0.0.0:1812. Limitez l'accès aux NAS (pare-feu).",
            "text"
        ),
    );
    Html(html).into_response()
}

async fn save_driver(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<DriverForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.role != "admin" {
        return html_error(
            StatusCode::FORBIDDEN,
            "Accès refusé",
            "Seuls les administrateurs peuvent modifier la configuration du constructeur.",
        );
    }
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    if !DRIVER_NAMES.contains(&form.driver.as_str()) {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Constructeur inconnu.",
        );
    }

    fn trim_opt(v: &Option<String>) -> &str {
        v.as_deref().map(str::trim).unwrap_or_default()
    }
    let provided = |v: &Option<String>, max: usize| -> Result<Option<String>, Response> {
        let t = trim_opt(v);
        if t.len() > max {
            return Err(html_error(
                StatusCode::BAD_REQUEST,
                "Requête invalide",
                "Longueur maximale dépassée sur un des champs (500 caractères).",
            ));
        }
        if t.is_empty() {
            Ok(None)
        } else {
            Ok(Some(t.to_string()))
        }
    };
    let check_url = |v: &Option<String>| -> Result<(), Response> {
        if let Some(u) = provided(v, 500)? {
            if !crate::portal::validate_http_url(&u) {
                return Err(html_error(
                    StatusCode::BAD_REQUEST,
                    "URL invalide",
                    "Les URL doivent commencer par http:// ou https://.",
                ));
            }
        }
        Ok(())
    };

    let mk = state.config.master_key;
    let save_secret = |pool: &crate::db::DbPool, key: &str, val: &Option<String>| {
        let pool = pool.clone();
        let key = key.to_string();
        let val = val.clone();
        async move {
            if let Some(v) = val {
                crate::db::set_setting_encrypted(&pool, &key, &v, &mk).await
            } else {
                Ok(())
            }
        }
    };
    let save_plain = |pool: &crate::db::DbPool, key: &str, val: &Option<String>| {
        let pool = pool.clone();
        let key = key.to_string();
        let val = val.clone();
        async move {
            if let Some(v) = val {
                crate::db::set_setting(&pool, &key, &v).await
            } else {
                Ok(())
            }
        }
    };

    if let Err(resp) = check_url(&form.unifi_url)
        .and(check_url(&form.omada_url))
        .and(check_url(&form.meraki_base_url))
        .and(check_url(&form.mist_portal_url))
        .and(check_url(&form.aruba_auth_url))
    {
        return resp;
    }

    let radius_listen = match provided(&form.radius_listen, 100) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Some(l) = &radius_listen {
        if l.parse::<std::net::SocketAddr>().is_err() {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Requête invalide",
                "L'écoute RADIUS doit être une adresse ip:port valide (ex. : 0.0.0.0:1812).",
            );
        }
    }

    let ssid = match provided(&form.meraki_ssid_number, 4) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Some(s) = &ssid {
        match s.parse::<u8>() {
            Ok(n) if n <= 14 => {}
            _ => {
                return html_error(
                    StatusCode::BAD_REQUEST,
                    "Requête invalide",
                    "Le numéro de SSID Meraki doit être compris entre 0 et 14.",
                );
            }
        }
    }

    let existing = |key: &str| {
        let pool = state.pool.clone();
        let key = key.to_string();
        async move {
            crate::db::get_setting_decrypted(&pool, &key, &mk)
                .await
                .unwrap_or_default()
        }
    };

    let driver = form.driver.as_str();
    let (
        unifi_pass_cur,
        omada_pass_cur,
        meraki_key_cur,
        mist_secret_cur,
        radius_secret_cur,
        huawei_secret_cur,
    ) = (
        existing("unifi_pass").await,
        existing("omada_operator_password").await,
        existing("meraki_api_key").await,
        existing("mist_api_secret").await,
        existing("radius_secret").await,
        existing("huawei_secret").await,
    );
    let mut errors: Vec<String> = Vec::new();
    let req = |cond: bool, msg: &str, errors: &mut Vec<String>| {
        if !cond {
            errors.push(msg.to_string());
        }
    };
    let unifi_pass_new = provided(&form.unifi_pass, 500).ok().flatten();
    let omada_pass_new = provided(&form.omada_operator_password, 500).ok().flatten();
    let meraki_key_new = provided(&form.meraki_api_key, 500).ok().flatten();
    let mist_secret_new = provided(&form.mist_api_secret, 500).ok().flatten();
    let radius_secret_new = provided(&form.radius_secret, 500).ok().flatten();
    let huawei_secret_new = provided(&form.huawei_secret, 500).ok().flatten();

    match driver {
        "unifi" => {
            req(
                !trim_opt(&form.unifi_url).is_empty(),
                "UniFi : URL du contrôleur requise.",
                &mut errors,
            );
            req(
                !trim_opt(&form.unifi_user).is_empty(),
                "UniFi : identifiant API requis.",
                &mut errors,
            );
            req(
                unifi_pass_new.is_some() || !unifi_pass_cur.is_empty(),
                "UniFi : mot de passe API requis (ou conservez l'existant en laissant vide).",
                &mut errors,
            );
        }
        "omada" => {
            req(
                !trim_opt(&form.omada_url).is_empty(),
                "Omada : URL du contrôleur requise.",
                &mut errors,
            );
            req(
                !trim_opt(&form.omada_controller_id).is_empty(),
                "Omada : identifiant du contrôleur requis.",
                &mut errors,
            );
            req(
                !trim_opt(&form.omada_operator_name).is_empty(),
                "Omada : nom du compte Hotspot Operator requis.",
                &mut errors,
            );
            req(
                omada_pass_new.is_some() || !omada_pass_cur.is_empty(),
                "Omada : mot de passe requis (ou conservez l'existant).",
                &mut errors,
            );
        }
        "meraki" => {
            req(
                meraki_key_new.is_some() || !meraki_key_cur.is_empty(),
                "Meraki : clé API requise (ou conservez l'existant).",
                &mut errors,
            );
            req(
                !trim_opt(&form.meraki_network_id).is_empty(),
                "Meraki : identifiant du réseau requis.",
                &mut errors,
            );
            req(
                ssid.is_some() || state.config.meraki_ssid_number.is_some(),
                "Meraki : numéro de SSID requis.",
                &mut errors,
            );
        }
        "mist" => {
            req(
                mist_secret_new.is_some() || !mist_secret_cur.is_empty(),
                "Mist : secret du portail requis (ou conservez l'existant).",
                &mut errors,
            );
            req(
                !trim_opt(&form.mist_wlan_id).is_empty(),
                "Mist : identifiant du WLAN requis.",
                &mut errors,
            );
        }
        "aruba" | "catalyst" => {
            req(
                radius_secret_new.is_some() || !radius_secret_cur.is_empty(),
                format!("{driver} : secret RADIUS requis (ou conservez l'existant).").as_str(),
                &mut errors,
            );
        }
        "huawei" => {
            req(
                !trim_opt(&form.huawei_ac_endpoint).is_empty(),
                "Huawei : adresse de l'AC (ip:port) requise.",
                &mut errors,
            );
            req(
                huawei_secret_new.is_some() || !huawei_secret_cur.is_empty(),
                "Huawei : secret Portal V2 requis (ou conservez l'existant).",
                &mut errors,
            );
            req(
                radius_secret_new.is_some() || !radius_secret_cur.is_empty(),
                "Huawei : secret RADIUS requis (ou conservez l'existant).",
                &mut errors,
            );
        }
        _ => {}
    }
    if !errors.is_empty() {
        let list = errors
            .iter()
            .map(|e| format!("<li>{}</li>", escape_html(e)))
            .collect::<String>();
        return html_error(
            StatusCode::BAD_REQUEST,
            "Configuration incomplète",
            &format!("<ul>{list}</ul>"),
        );
    }

    if let Err(e) = save_plain(&state.pool, "driver", &Some(form.driver.clone())).await {
        error!(error = %e, "Échec de l'enregistrement du constructeur");
    }
    let (unifi_url_new, unifi_user_new) = (
        provided(&form.unifi_url, 500).ok().flatten(),
        provided(&form.unifi_user, 200).ok().flatten(),
    );
    let (omada_url_new, omada_id_new, omada_name_new) = (
        provided(&form.omada_url, 500).ok().flatten(),
        provided(&form.omada_controller_id, 200).ok().flatten(),
        provided(&form.omada_operator_name, 200).ok().flatten(),
    );
    let (meraki_net_new, meraki_url_new, meraki_ssid_new) = (
        provided(&form.meraki_network_id, 200).ok().flatten(),
        provided(&form.meraki_base_url, 500).ok().flatten(),
        ssid.clone(),
    );
    let (mist_wlan_new, mist_url_new, aruba_url_new) = (
        provided(&form.mist_wlan_id, 200).ok().flatten(),
        provided(&form.mist_portal_url, 500).ok().flatten(),
        provided(&form.aruba_auth_url, 500).ok().flatten(),
    );
    let (huawei_ac_new, radius_listen_new) = (
        provided(&form.huawei_ac_endpoint, 200).ok().flatten(),
        radius_listen.clone(),
    );
    let bool_flag = |v: &Option<String>| -> Option<String> {
        v.as_deref()
            .map(|b| if b == "true" { "true" } else { "false" }.to_string())
    };
    let _ = (
        save_secret(&state.pool, "unifi_url", &unifi_url_new).await,
        save_secret(&state.pool, "unifi_user", &unifi_user_new).await,
        save_secret(&state.pool, "unifi_pass", &unifi_pass_new).await,
        save_plain(&state.pool, "unifi_is_os", &bool_flag(&form.unifi_is_os)).await,
        save_plain(
            &state.pool,
            "unifi_insecure_tls",
            &bool_flag(&form.unifi_insecure_tls),
        )
        .await,
        save_secret(&state.pool, "omada_url", &omada_url_new).await,
        save_secret(&state.pool, "omada_controller_id", &omada_id_new).await,
        save_secret(&state.pool, "omada_operator_name", &omada_name_new).await,
        save_secret(&state.pool, "omada_operator_password", &omada_pass_new).await,
        save_plain(
            &state.pool,
            "omada_insecure_tls",
            &bool_flag(&form.omada_insecure_tls),
        )
        .await,
        save_secret(&state.pool, "meraki_api_key", &meraki_key_new).await,
        save_secret(&state.pool, "meraki_network_id", &meraki_net_new).await,
        save_plain(&state.pool, "meraki_ssid_number", &meraki_ssid_new).await,
        save_secret(&state.pool, "meraki_base_url", &meraki_url_new).await,
        save_secret(&state.pool, "mist_api_secret", &mist_secret_new).await,
        save_secret(&state.pool, "mist_wlan_id", &mist_wlan_new).await,
        save_secret(&state.pool, "mist_portal_url", &mist_url_new).await,
        save_secret(&state.pool, "aruba_auth_url", &aruba_url_new).await,
        save_secret(&state.pool, "radius_secret", &radius_secret_new).await,
        save_plain(&state.pool, "radius_listen", &radius_listen_new).await,
        save_secret(&state.pool, "huawei_ac_endpoint", &huawei_ac_new).await,
        save_secret(&state.pool, "huawei_secret", &huawei_secret_new).await,
    );

    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "driver_updated",
        &format!("driver={}", form.driver),
    )
    .await;
    Redirect::to("/constructeur").into_response()
}

async fn create_voucher(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<VoucherForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    if form.duration_minutes == 0 || form.duration_minutes > 43_200 {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "La durée doit être comprise entre 1 et 43 200 minutes (30 jours).",
        );
    }
    if form.max_devices == 0 || form.max_devices > 1000 {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Le nombre d'appareils doit être compris entre 1 et 1000.",
        );
    }
    let expires_at = match form.expires_at.as_deref().filter(|s| !s.is_empty()) {
        Some(dt) => match parse_datetime_local(dt) {
            Some(ts) => Some(ts),
            None => {
                return html_error(
                    StatusCode::BAD_REQUEST,
                    "Date invalide",
                    "La date d'expiration saisie est invalide.",
                )
            }
        },
        None => None,
    };
    let code = generate_voucher_code();
    let hash = hash_voucher(&code, &state.config.master_key);
    let prefix = &code[..4];

    if let Err(e) = sqlx::query(
        crate::db::q("INSERT INTO vouchers (code_hash, code_prefix, duration_minutes, max_devices, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)"),
    )
    .bind(&hash)
    .bind(prefix)
    .bind(form.duration_minutes as i64)
    .bind(form.max_devices as i64)
    .bind(expires_at)
    .bind(now_ts())
    .execute(&state.pool)
    .await
    {
        error!(error = %e, "Échec de la création du voucher en base");
    }

    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "voucher_created",
        &format!(
            "prefix={prefix} duration={}min devices={} expires_at={:?}",
            form.duration_minutes, form.max_devices, expires_at
        ),
    )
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

async fn confirm_delete_voucher(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<DeleteVoucherQuery>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(code_hash) = q.code_hash.filter(|h| !h.is_empty()) else {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Aucun voucher désigné.",
        );
    };
    confirm_page(
        "/vouchers/delete",
        "Supprimer ce voucher",
        "Cette action est définitive : les appareils qui n'ont pas encore utilisé ce bon ne pourront plus s'en servir.",
        &session.csrf,
        &[("code_hash", &code_hash)],
    )
}

async fn confirm_revoke_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<RevokeSessionQuery>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(id) = q.id.filter(|i| !i.is_empty()) else {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Aucune session désignée.",
        );
    };
    confirm_page(
        "/sessions/revoke",
        "Révoquer cette session",
        "L'appareil sera déconnecté immédiatement du réseau Wi-Fi.",
        &session.csrf,
        &[("id", &id)],
    )
}

async fn confirm_delete_guest_data(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<DeleteMacQuery>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(mac) = q.mac.filter(|m| !m.is_empty()) else {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Aucune adresse MAC désignée.",
        );
    };
    confirm_page(
        "/privacy/delete",
        "Effacer les données de cette adresse MAC",
        "Cette action est définitive et exerce le droit à l'effacement (RGPD art. 17).",
        &session.csrf,
        &[("mac", &mac)],
    )
}

fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

pub async fn ensure_bootstrap_admin(
    pool: &crate::db::DbPool,
    username: &str,
    password: &str,
) -> Result<()> {
    let existing: Option<(String,)> = sqlx::query_as(crate::db::q(
        "SELECT password_hash FROM admin_users WHERE username = ?",
    ))
    .bind(username)
    .fetch_optional(pool)
    .await?;
    let hash = hash_password(password)?;
    match existing {
        Some((stored,)) => {
            if !verify_password(password, &stored) {
                sqlx::query(crate::db::q(
                    "UPDATE admin_users SET password_hash = ? WHERE username = ?",
                ))
                .bind(&hash)
                .bind(username)
                .execute(pool)
                .await?;
                info!("Mot de passe du compte d'amorçage mis à jour depuis l'environnement");
            }
        }
        None => {
            sqlx::query(
                crate::db::q("INSERT INTO admin_users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)"),
            )
            .bind(username)
            .bind(&hash)
            .bind(now_ts())
            .execute(pool)
            .await?;
            info!(username, "Compte administrateur d'amorçage créé");
        }
    }
    Ok(())
}

async fn count_admins(pool: &crate::db::DbPool) -> i64 {
    sqlx::query_scalar(crate::db::q(
        "SELECT COUNT(*) FROM admin_users WHERE role = 'admin'",
    ))
    .fetch_one(pool)
    .await
    .unwrap_or(0)
}

async fn users_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let is_admin = session.role == "admin";
    type AdminUserRow = (String, String, Option<String>, i64, Option<i64>);
    let rows: Vec<AdminUserRow> = if is_admin {
        sqlx::query_as(
            crate::db::q("SELECT username, role, totp_secret, created_at, last_login FROM admin_users ORDER BY username"),
        )
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut rows_html = String::new();
    for (username, role, totp, created, last_login) in &rows {
        let totp_status = if totp.is_some() {
            "activé"
        } else {
            "désactivé"
        };
        let actions = if username == &session.username {
            "<span>—</span>".to_string()
        } else {
            format!(
                r#"<form method="post" action="/users/delete" style="display:inline"><input type="hidden" name="_csrf" value="{session_csrf}"><input type="hidden" name="username" value="{username}"><button type="submit">Supprimer</button></form>"#,
                session_csrf = session.csrf,
                username = escape_html(username),
            )
        };
        rows_html.push_str(&format!(
            r#"<tr><td>{username}</td><td>{role}</td><td>{totp_status}</td><td>{created}</td><td>{last_login}</td><td>{actions}</td></tr>"#,
            username = escape_html(username),
            role = escape_html(role),
            created = created,
            last_login = last_login.map(|l| l.to_string()).unwrap_or_else(|| "—".into()),
        ));
    }
    if rows_html.is_empty() {
        rows_html = "<tr><td colspan=\"6\">Aucun utilisateur.</td></tr>".into();
    }

    let (users_title, admin_sections) = if is_admin {
        (
            "Utilisateurs administrateurs",
            format!(
                r#"<section>
      <table>
        <caption>Comptes d'accès à l'administration</caption>
        <thead><tr><th scope="col">Identifiant</th><th scope="col">Rôle</th><th scope="col">2FA</th><th scope="col">Créé à</th><th scope="col">Dernier login</th><th scope="col">Action</th></tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
    </section>

    <section>
      <h2>Ajouter un utilisateur</h2>
      <form method="post" action="/users/add">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <label for="u_name">Identifiant</label>
        <input id="u_name" type="text" name="username" required pattern="[A-Za-z0-9._-]+" maxlength="64">
        <label for="u_pwd">Mot de passe (12 caractères minimum)</label>
        <input id="u_pwd" type="password" name="password" required minlength="12" autocomplete="new-password">
        <label for="u_role">Rôle</label>
        <select id="u_role" name="role">
          <option value="admin">Administrateur (lecture et écriture)</option>
          <option value="observer">Observateur (lecture seule)</option>
        </select>
        <button type="submit">Créer le compte</button>
      </form>
    </section>"#,
                rows_html = rows_html,
                session_csrf = session.csrf,
            ),
        )
    } else {
        ("Mon compte", String::new())
    };

    let theme_class = admin_theme_class(&state.pool).await;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Utilisateurs - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>{users_title}</h1>
    {admin_sections}
    <section>
      <h2>Changer mon mot de passe</h2>
      <form method="post" action="/users/password">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <label for="cp_cur">Mot de passe actuel</label>
        <input id="cp_cur" type="password" name="current_password" required autocomplete="current-password">
        <label for="cp_new">Nouveau mot de passe (12 caractères minimum)</label>
        <input id="cp_new" type="password" name="new_password" required minlength="12" autocomplete="new-password">
        <button type="submit">Changer</button>
      </form>
      <p>Le changement de mot de passe déconnecte immédiatement toutes les sessions du compte.</p>
    </section>

    <section>
      <h2>Authentification à deux facteurs (TOTP)</h2>
      <form method="post" action="/users/totp">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <label for="t_user">Compte concerné</label>
        <select id="t_user" name="username">
          {totp_options}
        </select>
        <button type="submit" name="action" value="enable">Activer la 2FA</button>
        <button type="submit" name="action" value="disable">Désactiver la 2FA</button>
      </form>
      <p>L'activation génère un secret à saisir dans votre application d'authentification (Aegis, Google Authenticator…). La confirmation exige un code valide et déconnecte les sessions du compte.</p>
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html(&session.role, Some("users"), &session.csrf),
        session_csrf = session.csrf,
        totp_options = rows
            .iter()
            .filter(|(u, _, _, _, _)| is_admin || u == &session.username)
            .map(|(u, _, _, _, _)| format!(
                r#"<option value="{u}">{u}</option>"#,
                u = escape_html(u)
            ))
            .collect::<Vec<_>>()
            .join(""),
    );
    Html(html).into_response()
}

async fn add_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<AddUserForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    if !valid_username(&form.username) || form.password.len() < 12 {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Identifiant ou mot de passe invalide (12 caractères minimum).",
        );
    }
    if form.role != "admin" && form.role != "observer" {
        return html_error(StatusCode::BAD_REQUEST, "Requête invalide", "Rôle inconnu.");
    }
    let exists: Option<(String,)> = sqlx::query_as(crate::db::q(
        "SELECT username FROM admin_users WHERE username = ?",
    ))
    .bind(&form.username)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    if exists.is_some() {
        return html_error(
            StatusCode::CONFLICT,
            "Compte existant",
            "Cet identifiant est déjà pris.",
        );
    }
    let hash = match hash_password(&form.password) {
        Ok(h) => h,
        Err(e) => {
            error!(error = %e, "Échec du hachage du mot de passe");
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erreur interne",
                "Création impossible.",
            );
        }
    };
    if let Err(e) = sqlx::query(crate::db::q(
        "INSERT INTO admin_users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
    ))
    .bind(&form.username)
    .bind(&hash)
    .bind(&form.role)
    .bind(now_ts())
    .execute(&state.pool)
    .await
    {
        error!(error = %e, "Échec de création de l'utilisateur");
        return html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Erreur interne",
            "Création impossible.",
        );
    }
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "user_created",
        &format!("cible={} role={}", form.username, form.role),
    )
    .await;
    Redirect::to("/users").into_response()
}

async fn delete_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<DeleteUserForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    if form.username == session.username {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Action refusée",
            "Impossible de supprimer son propre compte.",
        );
    }
    let target_role: Option<(String,)> = sqlx::query_as(crate::db::q(
        "SELECT role FROM admin_users WHERE username = ?",
    ))
    .bind(&form.username)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    if target_role.is_none() {
        return html_error(
            StatusCode::NOT_FOUND,
            "Introuvable",
            "Ce compte n'existe pas.",
        );
    }
    if target_role.unwrap().0 == "admin" && count_admins(&state.pool).await <= 1 {
        return html_error(
            StatusCode::CONFLICT,
            "Action refusée",
            "Impossible de supprimer le dernier administrateur.",
        );
    }
    let _ = sqlx::query(crate::db::q("DELETE FROM admin_users WHERE username = ?"))
        .bind(&form.username)
        .execute(&state.pool)
        .await;
    revoke_user_sessions(&state.pool, &form.username).await;
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "user_deleted",
        &format!("cible={}", form.username),
    )
    .await;
    Redirect::to("/users").into_response()
}

async fn change_own_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<ChangePasswordForm>,
) -> Response {
    let session = match require_auth(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    if form.new_password.len() < 12 {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Le nouveau mot de passe doit contenir au moins 12 caractères.",
        );
    }
    let row: Option<(String,)> = sqlx::query_as(crate::db::q(
        "SELECT password_hash FROM admin_users WHERE username = ?",
    ))
    .bind(&session.username)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    let Some((hash,)) = row else {
        return redirect_login();
    };
    if !verify_password(&form.current_password, &hash) {
        return html_error(
            StatusCode::UNAUTHORIZED,
            "Connexion refusée",
            "Mot de passe actuel incorrect.",
        );
    }
    let new_hash = match hash_password(&form.new_password) {
        Ok(h) => h,
        Err(e) => {
            error!(error = %e, "Échec du hachage du mot de passe");
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erreur interne",
                "Changement impossible.",
            );
        }
    };
    if let Err(e) = sqlx::query(crate::db::q(
        "UPDATE admin_users SET password_hash = ? WHERE username = ?",
    ))
    .bind(&new_hash)
    .bind(&session.username)
    .execute(&state.pool)
    .await
    {
        error!(error = %e, "Échec du changement de mot de passe");
        return html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Erreur interne",
            "Changement impossible.",
        );
    }
    revoke_user_sessions(&state.pool, &session.username).await;
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "password_changed",
        "",
    )
    .await;
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, expired_cookie("admin_session"));
    resp
}

async fn toggle_totp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<TotpForm>,
) -> Response {
    let session = match require_auth(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if form.username != session.username && session.role != "admin" {
        return html_error(
            StatusCode::FORBIDDEN,
            "Accès refusé",
            "Chaque compte ne gère que sa propre 2FA.",
        );
    }
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    let target: Option<(Option<String>,)> = sqlx::query_as(crate::db::q(
        "SELECT totp_secret FROM admin_users WHERE username = ?",
    ))
    .bind(&form.username)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    let Some((_current_secret,)) = target else {
        return html_error(
            StatusCode::NOT_FOUND,
            "Introuvable",
            "Ce compte n'existe pas.",
        );
    };
    match form.action.as_str() {
        "disable" => {
            let _ = sqlx::query(crate::db::q(
                "UPDATE admin_users SET totp_secret = NULL, totp_last_used = NULL WHERE username = ?",
            ))
            .bind(&form.username)
            .execute(&state.pool)
            .await;
            revoke_user_sessions(&state.pool, &form.username).await;
            log_event(
                &state.pool,
                state.syslog.as_ref(),
                &session.username,
                "totp_disabled",
                &format!("cible={}", form.username),
            )
            .await;
            let mut resp = Redirect::to("/users").into_response();
            if form.username == session.username {
                resp.headers_mut()
                    .append(header::SET_COOKIE, expired_cookie("admin_session"));
            }
            resp
        }
        "enable" => {
            let secret = generate_totp_secret();
            totp_setup_page(&state, &session, &form.username, &secret, None).await
        }
        "confirm_enable" => {
            let Some(secret) = form.secret.as_deref().filter(|s| !s.is_empty()) else {
                return html_error(
                    StatusCode::BAD_REQUEST,
                    "Requête invalide",
                    "Secret manquant.",
                );
            };
            if !verify_totp(secret, form.code.as_deref().unwrap_or(""), now_ts()) {
                return totp_setup_page(
                    &state,
                    &session,
                    &form.username,
                    secret,
                    Some("Code invalide : vérifiez l'heure de votre appareil et réessayez."),
                )
                .await;
            }
            let encrypted = match crate::crypto::encrypt_secret(secret, &state.config.master_key) {
                Ok(e) => e,
                Err(e) => {
                    error!(error = %e, "Échec du chiffrement du secret TOTP");
                    return html_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Erreur interne",
                        "Activation impossible.",
                    );
                }
            };
            let _ = sqlx::query(crate::db::q(
                "UPDATE admin_users SET totp_secret = ? WHERE username = ?",
            ))
            .bind(&encrypted)
            .bind(&form.username)
            .execute(&state.pool)
            .await;
            revoke_user_sessions(&state.pool, &form.username).await;
            log_event(
                &state.pool,
                state.syslog.as_ref(),
                &session.username,
                "totp_enabled",
                &format!("cible={}", form.username),
            )
            .await;
            let mut resp = Redirect::to("/login").into_response();
            if form.username == session.username {
                resp.headers_mut()
                    .append(header::SET_COOKIE, expired_cookie("admin_session"));
            }
            resp
        }
        _ => html_error(
            StatusCode::BAD_REQUEST,
            "Requête invalide",
            "Action inconnue.",
        ),
    }
}

async fn totp_setup_page(
    state: &AppState,
    session: &AdminSession,
    username: &str,
    secret: &str,
    error_msg: Option<&str>,
) -> Response {
    let grouped: String = secret
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let issuer = "Portail";
    let otpauth = format!(
        "otpauth://totp/{issuer}:{}?secret={secret}&issuer={issuer}&digits=6&period=30",
        urlencode_component(username)
    );
    let err_html = error_msg
        .map(|e| format!("<div class=\"err\" role=\"alert\">{}</div>", escape_html(e)))
        .unwrap_or_default();
    let theme_class = admin_theme_class(&state.pool).await;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>2FA - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>Activer la 2FA pour {username}</h1>
    {err_html}
    <section>
      <p>Saisissez ce secret dans votre application d'authentification :</p>
      <p style="font-family:monospace;font-size:1.3rem;letter-spacing:.2em;word-break:break-all">{grouped}</p>
      <p>URI otpauth (si saisie manuelle) :</p>
      <p style="font-family:monospace;font-size:.8rem;word-break:break-all">{otpauth_html}</p>
      <form method="post" action="/users/totp">
        <input type="hidden" name="_csrf" value="{csrf}">
        <input type="hidden" name="action" value="confirm_enable">
        <input type="hidden" name="username" value="{username}">
        <input type="hidden" name="secret" value="{secret}">
        <label for="t_code">Code à 6 chiffres généré par l'application</label>
        <input id="t_code" type="text" name="code" required inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code">
        <button type="submit">Confirmer l'activation</button>
      </form>
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html(&session.role, Some("users"), &session.csrf),
        username = escape_html(username),
        otpauth_html = escape_html(&otpauth),
        csrf = session.csrf,
    );
    Html(html).into_response()
}

/// Encodage percent d'un composant d'URI (RFC 3986, sans encodage des
/// caractères non réservés).
fn urlencode_component(value: &str) -> String {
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

/// Sondage de santé pour l'orchestrateur / load balancer (sans authentification).
/// 200 si la base répond ; statut `degraded` si le contrôleur Wi-Fi est en échec.
async fn healthz(State(state): State<Arc<AppState>>) -> Response {
    let db_ok = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM settings")
        .fetch_one(&state.pool)
        .await
        .is_ok();
    let (has_driver, degraded) = {
        let h = state
            .driver_health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (state.driver.is_some(), h.degraded())
    };
    let pending: i64 = if db_ok {
        sqlx::query_scalar(crate::db::q(
            "SELECT COUNT(*) FROM pending_authorizations WHERE expires_at > ?",
        ))
        .bind(now_ts())
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0)
    } else {
        0
    };
    let status = if !db_ok {
        "error"
    } else if degraded {
        "degraded"
    } else {
        "ok"
    };
    let body = serde_json::json!({
        "status": status,
        "db": db_ok,
        "driver": { "configured": has_driver, "degraded": degraded },
        "pending_authorizations": pending
    })
    .to_string();
    let code = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        (code, body),
    )
        .into_response()
}

async fn metrics_endpoint(State(state): State<Arc<AppState>>) -> Response {
    let active: i64 = sqlx::query_scalar(crate::db::q(
        "SELECT COUNT(*) FROM sessions WHERE expires_at > ?",
    ))
    .bind(now_ts())
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        state.metrics.render(active.max(0) as u64),
    )
        .into_response()
}

async fn version_endpoint() -> Response {
    let body = format!(
        "{{\"name\":\"Portail\",\"version\":\"{}\"}}",
        env!("CARGO_PKG_VERSION")
    );
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_session_store_roundtrip() {
        let pool = crate::db::test_pool().await;
        sqlx::migrate!("./migrations/sqlite")
            .run(&pool)
            .await
            .unwrap();
        let key = [7u8; 32];
        sqlx::query(
            crate::db::q("INSERT INTO admin_users (username, password_hash, role, created_at) VALUES ('admin', 'x', 'admin', 0)"),
        )
        .execute(&pool)
        .await
        .unwrap();
        let (token, csrf) = create_session(&pool, &key, "admin").await.unwrap();
        assert_eq!(
            session_info(&pool, &key, &token).await.map(|s| s.csrf),
            Some(csrf)
        );
        remove_session(&pool, &key, &token).await;
        assert_eq!(session_info(&pool, &key, &token).await, None);
    }

    #[tokio::test]
    async fn test_session_store_unknown_token() {
        let pool = crate::db::test_pool().await;
        sqlx::migrate!("./migrations/sqlite")
            .run(&pool)
            .await
            .unwrap();
        let key = [7u8; 32];
        assert_eq!(session_info(&pool, &key, "inexistant").await, None);
    }

    #[tokio::test]
    async fn test_session_wrong_master_key() {
        let pool = crate::db::test_pool().await;
        sqlx::migrate!("./migrations/sqlite")
            .run(&pool)
            .await
            .unwrap();
        let (token, _) = create_session(&pool, &[1u8; 32], "admin").await.unwrap();
        assert_eq!(session_info(&pool, &[2u8; 32], &token).await, None);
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
        assert_eq!(csv_escape("=cmd|' /c calc'!A0"), "\"'=cmd|' /c calc'!A0\"");
        assert_eq!(csv_escape("+1+1"), "\"'+1+1\"");
        assert_eq!(csv_escape("-1"), "\"'-1\"");
        assert_eq!(csv_escape("@x"), "\"'@x\"");
        assert_eq!(csv_escape("aa:bb:cc:dd:ee:ff"), "aa:bb:cc:dd:ee:ff");
    }
}

/// Formate un timestamp Unix en date ISO 8601 UTC (export CSV newsletter).
fn fmt_iso_ts(ts: i64) -> String {
    let (y, m, d) = crate::db::civil_from_days(ts.div_euclid(86_400));
    let secs = ts.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[derive(Deserialize)]
struct NewsletterDeleteForm {
    _csrf: String,
    id: i64,
}

#[derive(Deserialize)]
struct NewsletterSettingsForm {
    _csrf: String,
    newsletter_enabled: Option<String>,
    newsletter_label: Option<String>,
    newsletter_retention_days: Option<String>,
}

async fn newsletter_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.role != "admin" {
        return html_error(
            StatusCode::FORBIDDEN,
            "Accès refusé",
            "Seuls les administrateurs peuvent consulter la newsletter.",
        );
    }

    let enabled = crate::db::get_setting(&state.pool, "newsletter_enabled")
        .await
        .as_deref()
        == Some("true");
    let label = escape_html(
        &crate::db::get_setting(&state.pool, "newsletter_label")
            .await
            .unwrap_or_default(),
    );
    let retention = crate::db::get_setting(&state.pool, "newsletter_retention_days")
        .await
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(365);

    let total: i64 = sqlx::query_scalar(crate::db::q("SELECT COUNT(*) FROM newsletter"))
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);

    let page = q.page.unwrap_or(1).max(1);
    let rows: Vec<(i64, String, i64, String)> = sqlx::query_as(crate::db::q(
        "SELECT id, email_encrypted, consented_at, site
         FROM newsletter ORDER BY consented_at DESC, id DESC LIMIT ? OFFSET ?",
    ))
    .bind(PAGE_SIZE)
    .bind(page_offset(page))
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let mut rows_html = String::new();
    for (id, encrypted, consented_at, site) in &rows {
        let email = match crate::crypto::decrypt_secret(encrypted, &state.config.master_key) {
            Ok(e) => escape_html(&e),
            Err(_) => "(e-mail illisible)".to_string(),
        };
        rows_html.push_str(&format!(
            r#"<tr><td>{email}</td><td>{date}</td><td>{site}</td><td><form method="post" action="/newsletter/delete"><input type="hidden" name="_csrf" value="{csrf}"><input type="hidden" name="id" value="{id}"><button type="submit">Supprimer</button></form></td></tr>"#,
            date = fmt_fr_ts(*consented_at),
            site = escape_html(site),
            csrf = session.csrf,
            id = id,
        ));
    }
    if rows_html.is_empty() {
        rows_html = "<tr><td colspan=\"4\">Aucun e-mail collecté.</td></tr>".into();
    }
    let has_more = page_offset(page) + PAGE_SIZE < total;

    let theme_class = admin_theme_class(&state.pool).await;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="fr" class="{theme_class}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Newsletter - Portail</title>
<style>{BASE_STYLE}</style>
</head>
<body>
  <a class="skip" href='#contenu'>Aller au contenu principal</a>
  {nav}
  <main id="contenu">
    <h1>Newsletter consentie</h1>
    <section aria-labelledby="nl-reglages">
      <h2 id="nl-reglages">Réglages</h2>
      <form method="post" action="/newsletter/reglages">
        <input type="hidden" name="_csrf" value="{session_csrf}">
        <label class="chk"><input type="checkbox" name="newsletter_enabled" value="true" {chk_enabled}> Proposer l'inscription à la newsletter sur le portail invité (case à cocher facultative)</label>
        <label for="nl_label">Libellé de la case de consentement (laisser vide pour le texte par défaut, 300 caractères max)</label>
        <input id="nl_label" type="text" name="newsletter_label" value="{label}" maxlength="300">
        <label for="nl_retention">Durée de conservation des e-mails (jours, 1 à 3650)</label>
        <input id="nl_retention" type="number" name="newsletter_retention_days" value="{retention}" min="1" max="3650" required>
        <button type="submit">Enregistrer</button>
      </form>
      <p class="hint">Les e-mails sont chiffrés au repos (AES-256-GCM), ne sont liés ni à la MAC ni à la session, et sont purgés automatiquement au terme de la durée de conservation.</p>
    </section>

    <section aria-labelledby="nl-inscrits">
      <h2 id="nl-inscrits">Inscrits</h2>
      <p class="hint">{total} e-mail(s) recueilli(s) avec consentement explicite.</p>
      <p><a href="/newsletter/export.csv">Exporter la liste complète en CSV</a> (l'export est journalisé dans l'audit, sans e-mail en clair).</p>
      <table>
        <caption>Page {page} — {total} inscrit(s) au total</caption>
        <thead><tr><th scope="col">E-mail</th><th scope="col">Consentement</th><th scope="col">Site</th><th scope="col">Action</th></tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
      {pager}
    </section>
  </main>
</body>
</html>"#,
        nav = nav_html(&session.role, Some("newsletter"), &session.csrf),
        session_csrf = session.csrf,
        chk_enabled = if enabled { "checked" } else { "" },
        label = label,
        retention = retention,
        total = total,
        rows_html = rows_html,
        page = page,
        pager = pager_html("/newsletter", page, has_more),
    );
    Html(html).into_response()
}

async fn save_newsletter_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<NewsletterSettingsForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.role != "admin" {
        return html_error(
            StatusCode::FORBIDDEN,
            "Accès refusé",
            "Seuls les administrateurs peuvent modifier la newsletter.",
        );
    }
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }

    let label = form.newsletter_label.unwrap_or_default();
    if label.trim().chars().count() > 300 {
        return html_error(
            StatusCode::BAD_REQUEST,
            "Libellé trop long",
            "Le libellé de la case de consentement ne doit pas dépasser 300 caractères.",
        );
    }
    let retention: i64 = match form
        .newsletter_retention_days
        .as_deref()
        .unwrap_or("365")
        .parse()
    {
        Ok(v) if (1..=3650).contains(&v) => v,
        _ => {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Durée invalide",
                "La durée de conservation doit être comprise entre 1 et 3650 jours.",
            );
        }
    };

    let _ = crate::db::set_setting(
        &state.pool,
        "newsletter_enabled",
        if form.newsletter_enabled.as_deref() == Some("true") {
            "true"
        } else {
            "false"
        },
    )
    .await;
    let _ = crate::db::set_setting(&state.pool, "newsletter_label", label.trim()).await;
    let _ = crate::db::set_setting(
        &state.pool,
        "newsletter_retention_days",
        &retention.to_string(),
    )
    .await;
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "newsletter_settings",
        "",
    )
    .await;
    let mut resp = Redirect::to("/newsletter").into_response();
    resp.headers_mut().insert(
        header::LOCATION,
        header::HeaderValue::from_static("/newsletter"),
    );
    resp
}

async fn newsletter_export(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.role != "admin" {
        return html_error(
            StatusCode::FORBIDDEN,
            "Accès refusé",
            "Seuls les administrateurs peuvent exporter la newsletter.",
        );
    }

    let rows: Vec<(String, i64, String)> = sqlx::query_as(crate::db::q(
        "SELECT email_encrypted, consented_at, site FROM newsletter ORDER BY consented_at, id",
    ))
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let mut csv = String::from("email,date_consentement,site\n");
    for (encrypted, consented_at, site) in &rows {
        let email =
            crate::crypto::decrypt_secret(encrypted, &state.config.master_key).unwrap_or_default();
        csv.push_str(&format!(
            "{},{},{}\n",
            csv_escape(&email),
            fmt_iso_ts(*consented_at),
            csv_escape(site)
        ));
    }
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "newsletter_export",
        &format!("{} adresse(s)", rows.len()),
    )
    .await;

    let now = now_ts();
    let (y, m, d) = crate::db::civil_from_days(now.div_euclid(86_400));
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/csv; charset=utf-8"),
        )
        .header(
            header::CONTENT_DISPOSITION,
            header::HeaderValue::from_str(&format!(
                "attachment; filename=\"newsletter-{y:04}{m:02}{d:02}.csv\""
            ))
            .unwrap_or_else(|_| header::HeaderValue::from_static("attachment")),
        )
        .body(Body::from(csv))
        .unwrap_or_else(|_| Html(String::new()).into_response());
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

async fn delete_newsletter_entry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<NewsletterDeleteForm>,
) -> Response {
    let session = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if session.role != "admin" {
        return html_error(
            StatusCode::FORBIDDEN,
            "Accès refusé",
            "Seuls les administrateurs peuvent supprimer un inscrit.",
        );
    }
    if !constant_time_eq(&session.csrf, &form._csrf) {
        return html_error(
            StatusCode::FORBIDDEN,
            "Requête refusée",
            "Jeton CSRF invalide : rechargez la page et réessayez.",
        );
    }
    let res = sqlx::query(crate::db::q("DELETE FROM newsletter WHERE id = ?"))
        .bind(form.id)
        .execute(&state.pool)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0);
    log_event(
        &state.pool,
        state.syslog.as_ref(),
        &session.username,
        "newsletter_delete",
        &format!("{} ligne(s)", res),
    )
    .await;
    Redirect::to("/newsletter").into_response()
}
