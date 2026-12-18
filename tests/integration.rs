use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use captive_portal::{admin, config::AppConfig, db, metrics::Metrics, portal, AppState};
use std::{net::SocketAddr, sync::Arc};
use tower::ServiceExt;

struct TestApp {
    admin: Router,
    portal: Router,
    state: Arc<AppState>,
}

fn test_config(master_key: [u8; 32]) -> AppConfig {
    AppConfig {
        db_path: String::new(),
        db_backend: "sqlite".into(),
        database_url: None,
        trust_proxy_headers: false,
        force_secure_cookies: false,
        portal_listen: "127.0.0.1:0".into(),
        admin_listen: "127.0.0.1:0".into(),
        master_key,
        admin_user: "admin".into(),
        admin_password: "mot-de-passe-de-test-solide".into(),
        unifi_url: None,
        unifi_user: None,
        unifi_pass: None,
        unifi_is_os: true,
        unifi_insecure_tls: false,
        driver: "none".into(),
        omada_url: None,
        omada_controller_id: None,
        omada_operator_name: None,
        omada_operator_password: None,
        omada_insecure_tls: false,
        meraki_api_key: None,
        meraki_network_id: None,
        meraki_ssid_number: None,
        meraki_base_url: None,
        mist_api_secret: None,
        mist_wlan_id: None,
        mist_portal_url: None,
        aruba_auth_url: None,
        radius_secret: Some("secret-de-test".into()),
        radius_listen: "127.0.0.1:0".into(),
        huawei_ac_endpoint: None,
        huawei_secret: None,
        gdpr_retention_extra_sec: 3600,
        audit_retention_sec: 365 * 86400,
        allowed_redirect_hosts: vec!["monsite.fr".into()],
        syslog_host: None,
        webhook_url: None,
        webhook_token: None,
        portal_tls_cert: None,
        portal_tls_key: None,
        admin_tls_cert: None,
        admin_tls_key: None,
    }
}

async fn setup() -> TestApp {
    let db_path = std::env::temp_dir().join(format!("portail-test-{}.db", uuid::Uuid::new_v4()));
    let pool = db::init_db(db_path.to_str().unwrap()).await.unwrap();
    let config = test_config([7u8; 32]);
    admin::ensure_bootstrap_admin(&pool, &config.admin_user, &config.admin_password)
        .await
        .unwrap();
    let state = Arc::new(AppState {
        pool,
        config,
        driver: None,
        driver_health: Arc::new(std::sync::Mutex::new(
            captive_portal::notify::DriverHealth::default(),
        )),
        syslog: None,
        metrics: Metrics::default(),
    });
    TestApp {
        admin: admin::router(state.clone()),
        portal: portal::router(state.clone()),
        state,
    }
}

fn test_connect_info() -> axum::extract::ConnectInfo<SocketAddr> {
    axum::extract::ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678)))
}

fn get(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().uri(uri).extension(test_connect_info());
    if let Some(c) = cookie {
        builder = builder.header("cookie", c);
    }
    builder.body(Body::empty()).unwrap()
}

fn post_form(uri: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .extension(test_connect_info())
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        builder = builder.header("cookie", c);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

fn cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let s = v.to_str().ok()?;
            let (k, rest) = s.split_once('=')?;
            (k == name)
                .then(|| rest.split(';').next().map(|v| format!("{k}={v}")))
                .flatten()
        })
}

async fn body_text(body: axum::body::Body) -> String {
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    String::from_utf8_lossy(&bytes).to_string()
}

#[tokio::test]
async fn admin_requires_session() {
    let app = setup().await;
    let resp = app.admin.clone().oneshot(get("/", None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers().get("location").unwrap(), "/login");
}

#[tokio::test]
async fn login_flow_sets_session() {
    let app = setup().await;

    let resp = app
        .admin
        .clone()
        .oneshot(get("/login", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let login_csrf_cookie = cookie_value(resp.headers(), "login_csrf").unwrap();
    let page = body_text(resp.into_body()).await;
    let csrf = page
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();

    let resp = app
        .admin
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!("username=admin&password=mot-de-passe-de-test-solide&_csrf={csrf}"),
        ))
        .await
        .unwrap();
    if resp.status() != StatusCode::SEE_OTHER {
        panic!(
            "status={} body={:?}",
            resp.status(),
            body_text(resp.into_body()).await
        );
    }
    assert!(cookie_value(resp.headers(), "admin_session").is_some());
}

#[tokio::test]
async fn login_rejects_bad_csrf_and_bad_credentials() {
    let app = setup().await;

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/login",
            None,
            "username=admin&password=mot-de-passe-de-test-solide&_csrf=bad",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = app
        .admin
        .clone()
        .oneshot(get("/login", None))
        .await
        .unwrap();
    let login_csrf_cookie = cookie_value(resp.headers(), "login_csrf").unwrap();
    let page = body_text(resp.into_body()).await;
    let csrf = page
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();

    let resp = app
        .admin
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!("username=admin&password=mauvais-mot-de-passe&_csrf={csrf}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn full_voucher_flow() {
    let app = setup().await;

    let resp = app
        .admin
        .clone()
        .oneshot(get("/login", None))
        .await
        .unwrap();
    let login_csrf_cookie = cookie_value(resp.headers(), "login_csrf").unwrap();
    let page = body_text(resp.into_body()).await;
    let csrf = page
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!("username=admin&password=mot-de-passe-de-test-solide&_csrf={csrf}"),
        ))
        .await
        .unwrap();
    let session_cookie = cookie_value(resp.headers(), "admin_session").unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(get("/", Some(&session_cookie)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let dashboard = body_text(resp.into_body()).await;
    let session_csrf = dashboard
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/vouchers",
            Some(&session_cookie),
            &format!("_csrf={session_csrf}&duration_minutes=60&max_devices=1"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp.into_body()).await;
    let code = page
        .split("<strong>")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap();

    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            &format!("client_mac=aa:bb:cc:dd:ee:ff&code={code}&consent=on"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            &format!("client_mac=11:22:33:44:55:66&code={code}&consent=on"),
        ))
        .await
        .unwrap();
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("Code ou mot de passe invalide"));

    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);
}

#[tokio::test]
async fn portal_rejects_missing_consent_and_bad_mac() {
    let app = setup().await;

    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            "client_mac=aa:bb:cc:dd:ee:ff&code=x",
        ))
        .await
        .unwrap();
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("mention de confidentialité"));

    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            "client_mac=not-a-mac&code=x&consent=on",
        ))
        .await
        .unwrap();
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("Adresse MAC client invalide"));
}

#[tokio::test]
async fn admin_pages_require_auth() {
    let app = setup().await;
    for path in [
        "/vouchers",
        "/sessions",
        "/privacy",
        "/audit",
        "/vouchers/delete?code_hash=x",
    ] {
        let resp = app.admin.clone().oneshot(get(path, None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "path {path}");
    }
    let resp = app
        .admin
        .clone()
        .oneshot(get("/metrics", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = app.admin.oneshot(get("/version", None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = body_text(resp.into_body()).await;
    assert!(text.contains("version"));
}

async fn login(app: &TestApp, username: &str, password: &str) -> String {
    let resp = app
        .admin
        .clone()
        .oneshot(get("/login", None))
        .await
        .unwrap();
    let login_csrf_cookie = cookie_value(resp.headers(), "login_csrf").unwrap();
    let page = body_text(resp.into_body()).await;
    let csrf = page
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!("username={username}&password={password}&_csrf={csrf}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    cookie_value(resp.headers(), "admin_session").unwrap()
}

async fn dashboard_csrf(app: &TestApp, cookie: &str) -> String {
    let resp = app
        .admin
        .clone()
        .oneshot(get("/", Some(cookie)))
        .await
        .unwrap();
    let page = body_text(resp.into_body()).await;
    page.split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn observer_cannot_write() {
    let app = setup().await;
    sqlx::query(
        "INSERT INTO admin_users (username, password_hash, role, created_at) VALUES ('obs', ?, 'observer', 0)",
    )
    .bind(captive_portal::crypto::hash_password("mot-de-passe-observateur").unwrap())
    .execute(&app.state.pool)
    .await
    .unwrap();

    let cookie = login(&app, "obs", "mot-de-passe-observateur").await;

    let resp = app
        .admin
        .clone()
        .oneshot(get("/vouchers", Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .admin
        .clone()
        .oneshot(get("/users", Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/vouchers",
            Some(&cookie),
            "_csrf=impossible-d-obtenir-un-csrf-ici&duration_minutes=60&max_devices=1",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn password_change_revokes_sessions() {
    let app = setup().await;
    let cookie = login(&app, "admin", "mot-de-passe-de-test-solide").await;
    let csrf = dashboard_csrf(&app, &cookie).await;

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/users/password",
            Some(&cookie),
            &format!(
                "_csrf={csrf}&current_password=mot-de-passe-de-test-solide&new_password=nouvelle-passephrase-tout-aussi-solide"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let resp = app
        .admin
        .clone()
        .oneshot(get("/", Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers().get("location").unwrap(), "/login");
}

#[tokio::test]
async fn login_with_totp_required() {
    let app = setup().await;
    let secret = captive_portal::crypto::generate_totp_secret();
    sqlx::query("UPDATE admin_users SET totp_secret = ? WHERE username = 'admin'")
        .bind(captive_portal::crypto::encrypt_secret(&secret, &[7u8; 32]).unwrap())
        .execute(&app.state.pool)
        .await
        .unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(get("/login", None))
        .await
        .unwrap();
    let login_csrf_cookie = cookie_value(resp.headers(), "login_csrf").unwrap();
    let page = body_text(resp.into_body()).await;
    let csrf = page
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!("username=admin&password=mot-de-passe-de-test-solide&_csrf={csrf}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let code = captive_portal::crypto::totp_at(&secret, db::now_ts()).unwrap();
    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!(
                "username=admin&password=mot-de-passe-de-test-solide&totp_code={code}&_csrf={csrf}"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(cookie_value(resp.headers(), "admin_session").is_some());
}

#[tokio::test]
async fn landing_and_info_pages() {
    let app = setup().await;

    let pwd_hash = captive_portal::crypto::hash_password("mot-de-passe-invite-solide").unwrap();
    db::set_setting(&app.state.pool, "guest_password_hash", &pwd_hash)
        .await
        .unwrap();
    db::set_setting(&app.state.pool, "landing_enabled", "true")
        .await
        .unwrap();
    db::set_setting(&app.state.pool, "landing_site_url", "https://monsite.fr")
        .await
        .unwrap();
    db::set_setting(&app.state.pool, "landing_site_label", "Notre site")
        .await
        .unwrap();
    db::set_setting(&app.state.pool, "info_enabled", "true")
        .await
        .unwrap();
    db::set_setting(&app.state.pool, "info_title", "Infos & activités")
        .await
        .unwrap();
    db::set_setting(
        &app.state.pool,
        "info_intro",
        "Bienvenue ! Voici nos horaires.",
    )
    .await
    .unwrap();
    db::set_setting(
        &app.state.pool,
        "info_links",
        r#"[{"label":"Notre chaîne","url":"https://www.youtube.com/@exemple"}]"#,
    )
    .await
    .unwrap();
    db::set_setting(
        &app.state.pool,
        "info_images",
        r#"[{"label":"La piscine","url":"https://monsite.fr/piscine.jpg"}]"#,
    )
    .await
    .unwrap();

    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            "client_mac=aa:bb:cc:dd:ee:ff&code=mot-de-passe-invite-solide&consent=on&redirect_url=https%3A%2F%2Fmonsite.fr%2Faccueil",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("Vous êtes connecté"));
    assert!(page.contains("Continuer sur Internet"));
    assert!(page.contains("https://monsite.fr"));
    assert!(page.contains("Notre site"));
    assert!(page.contains("/guest/s/default/info"));

    let resp = app
        .portal
        .clone()
        .oneshot(get("/guest/s/default/info", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let info = body_text(resp.into_body()).await;
    assert!(info.contains("Infos &amp; activités"));
    assert!(info.contains("Bienvenue ! Voici nos horaires."));
    assert!(info.contains("https://www.youtube.com/@exemple"));
    assert!(info.contains("https://monsite.fr/piscine.jpg"));
    assert!(info.contains("alt=\"La piscine\""));
}

#[tokio::test]
async fn info_page_disabled_is_404_and_landing_falls_back() {
    let app = setup().await;

    let pwd_hash = captive_portal::crypto::hash_password("mot-de-passe-invite-solide").unwrap();
    db::set_setting(&app.state.pool, "guest_password_hash", &pwd_hash)
        .await
        .unwrap();
    db::set_setting(&app.state.pool, "landing_enabled", "true")
        .await
        .unwrap();

    let resp = app
        .portal
        .clone()
        .oneshot(get("/guest/s/default/info", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            "client_mac=aa:bb:cc:dd:ee:ff&code=mot-de-passe-invite-solide&consent=on",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("Vous avez maintenant accès à Internet"));
    assert!(!page.contains("Vous êtes connecté"));
}

#[tokio::test]
async fn handoff_aruba_session_persistee_et_csp_form_action() {
    let driver: std::sync::Arc<dyn captive_portal::drivers::CaptiveDriver> =
        std::sync::Arc::new(captive_portal::drivers::aruba::ArubaDriver::new(None));
    let db_path = std::env::temp_dir().join(format!("portail-test-{}.db", uuid::Uuid::new_v4()));
    let pool = db::init_db(db_path.to_str().unwrap()).await.unwrap();
    let mut config = test_config([7u8; 32]);
    config.driver = "aruba".into();
    admin::ensure_bootstrap_admin(&pool, &config.admin_user, &config.admin_password)
        .await
        .unwrap();
    let state = Arc::new(AppState {
        pool,
        config,
        driver: Some(driver),
        driver_health: Arc::new(std::sync::Mutex::new(
            captive_portal::notify::DriverHealth::default(),
        )),
        syslog: None,
        metrics: Metrics::default(),
    });
    let app = TestApp {
        admin: admin::router(state.clone()),
        portal: portal::router(state.clone()),
        state,
    };

    let pwd_hash = captive_portal::crypto::hash_password("mot-de-passe-invite-solide").unwrap();
    db::set_setting(&app.state.pool, "guest_password_hash", &pwd_hash)
        .await
        .unwrap();

    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            "client_mac=AA-BB-CC-DD-EE-FF&code=mot-de-passe-invite-solide&consent=on",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        csp.contains("form-action 'self' securelogin.arubanetworks.com"),
        "CSP sans form-action handoff : {csp}"
    );
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("Terminer la connexion"));
    assert!(page.contains("action=\"https://securelogin.arubanetworks.com/auth/index.html/u\""));

    let sessions: i64 = sqlx::query_scalar(db::q_dyn(
        "SELECT COUNT(*) FROM sessions WHERE client_mac = 'aa:bb:cc:dd:ee:ff' AND driver_type = 'aruba'"
            .to_string(),
    ))
    .fetch_one(&app.state.pool)
    .await
    .unwrap();
    assert_eq!(
        sessions, 1,
        "session persistée AVANT le handoff (MAC normalisée)"
    );
}

#[tokio::test]
async fn mist_login_post_sans_code_rend_la_page() {
    let app = setup().await;
    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/login",
            None,
            "client_mac=AA:BB:CC:DD:EE:FF&ap_mac=ap-mist-1&redirect_url=https://exemple.fr/apres",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("name=\"client_mac\""));
    assert!(page.contains("https://exemple.fr/apres"));
}

#[tokio::test]
async fn enregistrement_personnalisation_sans_champs_landing_reussit() {
    let app = setup().await;

    let resp = app
        .admin
        .clone()
        .oneshot(get("/login", None))
        .await
        .unwrap();
    let login_csrf_cookie = cookie_value(resp.headers(), "login_csrf").unwrap();
    let page = body_text(resp.into_body()).await;
    let csrf = page
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!("username=admin&password=mot-de-passe-de-test-solide&_csrf={csrf}"),
        ))
        .await
        .unwrap();
    let session_cookie = cookie_value(resp.headers(), "admin_session").unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(get("/", Some(&session_cookie)))
        .await
        .unwrap();
    let dashboard = body_text(resp.into_body()).await;
    let session_csrf = dashboard
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/settings",
            Some(&session_cookie),
            &format!(
                "_csrf={session_csrf}&portal_title=Acc%C3%A8s+Wi-Fi+Invit%C3%A9&portal_subtitle=Authentifiez-vous&portal_theme=dark&primary_color=%231d4ed8&rgpd_notice=Notice+RGPD&default_duration_min=120"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/settings/landing",
            Some(&session_cookie),
            &format!(
                "_csrf={session_csrf}&landing_enabled=true&landing_site_url=https://exemple.fr&landing_site_label=Site+de+l%27%C3%A9tablissement&info_title=Infos&info_intro=Bienvenue&info_links=&info_images="
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn constructeur_enregistre_le_driver_avec_secret_chiffre() {
    let app = setup().await;

    let resp = app
        .admin
        .clone()
        .oneshot(get("/login", None))
        .await
        .unwrap();
    let login_csrf_cookie = cookie_value(resp.headers(), "login_csrf").unwrap();
    let page = body_text(resp.into_body()).await;
    let csrf = page
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!("username=admin&password=mot-de-passe-de-test-solide&_csrf={csrf}"),
        ))
        .await
        .unwrap();
    let session_cookie = cookie_value(resp.headers(), "admin_session").unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(get("/constructeur", Some(&session_cookie)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("Constructeur Wi-Fi"));
    assert!(page.contains("Serveur RADIUS intégré"));

    let resp = app
        .admin
        .clone()
        .oneshot(get("/", Some(&session_cookie)))
        .await
        .unwrap();
    let dashboard = body_text(resp.into_body()).await;
    let session_csrf = dashboard
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/constructeur",
            Some(&session_cookie),
            &format!(
                "_csrf={session_csrf}&driver=aruba&aruba_auth_url=&radius_secret=secret-radius-test-2026&radius_listen=0.0.0.0:1812"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let pool = &app.state.pool;
    assert_eq!(
        captive_portal::db::get_setting(pool, "driver")
            .await
            .as_deref(),
        Some("aruba")
    );
    let secret = captive_portal::db::get_setting(pool, "radius_secret")
        .await
        .unwrap();
    assert_ne!(secret, "secret-radius-test-2026");
    let decrypted =
        captive_portal::crypto::decrypt_secret(&secret, &app.state.config.master_key).unwrap();
    assert_eq!(decrypted, "secret-radius-test-2026");

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/constructeur",
            Some(&session_cookie),
            &format!("_csrf={session_csrf}&driver=omada"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("Configuration incomplète"));
}

#[tokio::test]
async fn apparence_admin_theme_sombre_clair() {
    let app = setup().await;

    let resp = app
        .admin
        .clone()
        .oneshot(get("/login", None))
        .await
        .unwrap();
    let login_csrf_cookie = cookie_value(resp.headers(), "login_csrf").unwrap();
    let page = body_text(resp.into_body()).await;
    let csrf = page
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/login",
            Some(&login_csrf_cookie),
            &format!("username=admin&password=mot-de-passe-de-test-solide&_csrf={csrf}"),
        ))
        .await
        .unwrap();
    let session_cookie = cookie_value(resp.headers(), "admin_session").unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(get("/", Some(&session_cookie)))
        .await
        .unwrap();
    let dashboard = body_text(resp.into_body()).await;
    assert!(dashboard.contains("Apparence de l'administration"));
    let session_csrf = dashboard
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/settings/apparence",
            Some(&session_cookie),
            &format!("_csrf={session_csrf}&admin_theme=light"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let resp = app
        .admin
        .clone()
        .oneshot(get("/", Some(&session_cookie)))
        .await
        .unwrap();
    let dashboard = body_text(resp.into_body()).await;
    assert!(dashboard.contains("class=\"t-light\""));

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/settings/apparence",
            Some(&session_cookie),
            &format!("_csrf={session_csrf}&admin_theme=rose"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn favicon_svg_servi() {
    let app = setup().await;
    let resp = app
        .admin
        .clone()
        .oneshot(get("/favicon.svg", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("image/svg+xml")
    );
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("<svg"));
}

#[tokio::test]
async fn dashboard_affiche_activite_et_top_clients() {
    let app = setup().await;
    let cookie = login(&app, "admin", "mot-de-passe-de-test-solide").await;

    let now = db::now_ts();
    let today = now.div_euclid(86400);
    let seeds: [(&str, i64); 4] = [
        ("aa:bb:cc:dd:ee:01", 0),
        ("aa:bb:cc:dd:ee:01", 0),
        ("aa:bb:cc:dd:ee:01", 1),
        ("aa:bb:cc:dd:ee:02", 2),
    ];
    for (mac, offset_days) in seeds {
        let authorized = (today - offset_days) * 86400 + 3600;
        sqlx::query(
            "INSERT INTO sessions (id, client_mac, ap_mac, driver_type, auth_method, authorized_at, expires_at, consent_version, site)
             VALUES (?, ?, NULL, 'none', 'voucher', ?, ?, '1', '')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(mac)
        .bind(authorized)
        .bind(authorized + 7200)
        .execute(&app.state.pool)
        .await
        .unwrap();
    }

    let resp = app
        .admin
        .clone()
        .oneshot(get("/", Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp.into_body()).await;

    assert!(page.contains("Activité des connexions"));
    assert!(page.contains("Connexions (24 h)"));
    assert_eq!(page.matches("class=\"bar\"").count(), 7);

    assert!(page.contains("Top clients"));
    assert!(page.contains("<td>aa:bb:cc:dd:ee:01</td><td>3</td>"));
    assert!(page.contains("<td>aa:bb:cc:dd:ee:02</td><td>1</td>"));
    assert!(page.contains("à 01h00 (UTC)"));
}

#[tokio::test]
async fn dashboard_filtre_periode_et_ventilation_methode() {
    let app = setup().await;
    let cookie = login(&app, "admin", "mot-de-passe-de-test-solide").await;

    let now = db::now_ts();
    let today = now.div_euclid(86400);
    let seeds: [(&str, i64, &str); 3] = [
        ("aa:bb:cc:dd:ee:10", 0, "voucher"),
        ("aa:bb:cc:dd:ee:11", 0, "voucher"),
        ("aa:bb:cc:dd:ee:12", 1, "password"),
    ];
    for (mac, offset_days, methode) in seeds {
        let authorized = (today - offset_days) * 86400 + 3600;
        sqlx::query(
            "INSERT INTO sessions (id, client_mac, ap_mac, driver_type, auth_method, authorized_at, expires_at, consent_version, site)
             VALUES (?, ?, NULL, 'none', ?, ?, ?, '1', '')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(mac)
        .bind(methode)
        .bind(authorized)
        .bind(authorized + 7200)
        .execute(&app.state.pool)
        .await
        .unwrap();
    }

    async fn fetch(app: &TestApp, cookie: &str, periode: &str) -> String {
        let resp = app
            .admin
            .clone()
            .oneshot(get(&format!("/{periode}"), Some(cookie)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        body_text(resp.into_body()).await
    }

    let defaut = fetch(&app, &cookie, "").await;
    assert!(
        defaut.contains("Répartition par méthode d&#39;authentification")
            || defaut.contains("Répartition par méthode d'authentification")
    );
    assert!(defaut.contains("Bon (voucher)"));
    assert!(defaut.contains("<td>Bon (voucher)</td><td>2</td>"));
    assert!(defaut.contains("<td>Mot de passe</td><td>1</td>"));
    assert_eq!(defaut.matches("class=\"bar\"").count(), 7);
    assert!(defaut.contains("value=\"7j\" selected"));

    let h24 = fetch(&app, &cookie, "?periode=24h").await;
    assert_eq!(h24.matches("class=\"bar\"").count(), 24);
    assert!(h24.contains("value=\"24h\" selected"));
    assert!(h24.contains("par heure"));

    let j30 = fetch(&app, &cookie, "?periode=30j").await;
    assert_eq!(j30.matches("class=\"bar\"").count(), 30);
    assert!(j30.contains("value=\"30j\" selected"));

    let invalide = fetch(&app, &cookie, "?periode=bogus").await;
    assert_eq!(invalide.matches("class=\"bar\"").count(), 7);
}

#[tokio::test]
async fn newsletter_consentement_export_et_suppression() {
    let app = setup().await;
    let cookie = login(&app, "admin", "mot-de-passe-de-test-solide").await;
    let csrf = dashboard_csrf(&app, &cookie).await;

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/newsletter/reglages",
            Some(&cookie),
            &format!(
                "_csrf={csrf}&newsletter_enabled=true&newsletter_label=Recevez nos actualites&newsletter_retention_days=365"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    async fn creer_voucher(app: &TestApp, cookie: &str, csrf: &str) -> String {
        let resp = app
            .admin
            .clone()
            .oneshot(post_form(
                "/vouchers",
                Some(cookie),
                &format!("_csrf={csrf}&duration_minutes=60&max_devices=1"),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let page = body_text(resp.into_body()).await;
        page.split("<strong>")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .to_string()
    }

    let code = creer_voucher(&app, &cookie, &csrf).await;
    let resp = app
        .portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            &format!(
                "client_mac=aa:bb:cc:dd:ee:01&code={code}&consent=on&newsletter_email=Camille@Example.fr&newsletter_consent=on"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let code = creer_voucher(&app, &cookie, &csrf).await;
    app.portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            &format!("client_mac=aa:bb:cc:dd:ee:02&code={code}&consent=on&newsletter_email=sans-consentement@example.fr"),
        ))
        .await
        .unwrap();

    let code = creer_voucher(&app, &cookie, &csrf).await;
    app.portal
        .clone()
        .oneshot(post_form(
            "/guest/s/default/authorize",
            None,
            &format!(
                "client_mac=aa:bb:cc:dd:ee:03&code={code}&consent=on&newsletter_email=pas-un-email&newsletter_consent=on"
            ),
        ))
        .await
        .unwrap();

    let (count, encrypted): (i64, String) =
        sqlx::query_as("SELECT COUNT(*), MIN(email_encrypted) FROM newsletter")
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
    let dechiffre =
        captive_portal::crypto::decrypt_secret(&encrypted, &app.state.config.master_key).unwrap();
    assert_eq!(dechiffre, "camille@example.fr");
    assert_ne!(encrypted, dechiffre, "l'e-mail doit être chiffré au repos");

    let resp = app
        .admin
        .clone()
        .oneshot(get("/newsletter", Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("Newsletter consentie"));
    assert!(page.contains("camille@example.fr"));
    assert!(page.contains("value=\"365\""));

    let resp = app
        .admin
        .clone()
        .oneshot(get("/newsletter/export.csv", Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/csv; charset=utf-8")
    );
    let csv = body_text(resp.into_body()).await;
    assert!(csv.starts_with("email,date_consentement,site\n"));
    assert!(csv.contains("camille@example.fr"));

    let audit: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'newsletter_export'")
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(audit, 1);

    let resp = app
        .admin
        .clone()
        .oneshot(post_form(
            "/newsletter/delete",
            Some(&cookie),
            &format!("_csrf={csrf}&id=1"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM newsletter")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn newsletter_champ_portail_selon_reglage() {
    let app = setup().await;

    let resp = app
        .portal
        .clone()
        .oneshot(get("/guest/s/default", None))
        .await
        .unwrap();
    let page = body_text(resp.into_body()).await;
    assert!(!page.contains("newsletter_consent"));

    sqlx::query(
        "INSERT INTO settings (key, value, is_encrypted) VALUES ('newsletter_enabled', 'true', 0)",
    )
    .execute(&app.state.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO settings (key, value, is_encrypted) VALUES ('newsletter_label', 'Je veux les actualites', 0)")
        .execute(&app.state.pool)
        .await
        .unwrap();

    let resp = app
        .portal
        .clone()
        .oneshot(get("/guest/s/default", None))
        .await
        .unwrap();
    let page = body_text(resp.into_body()).await;
    assert!(page.contains("newsletter_consent"));
    assert!(page.contains("Je veux les actualites"));
    let consent_required = page
        .split("newsletter_consent")
        .nth(1)
        .unwrap_or_default()
        .contains("required");
    assert!(!consent_required, "la newsletter doit être facultative");
}

#[tokio::test]
async fn tls_natif_sert_une_page_en_https_avec_certificat_genere() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let dir = std::env::temp_dir().join(format!("portail-tls-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    let server_cfg = std::sync::Arc::new(
        captive_portal::tls::server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
            .unwrap(),
    );
    let listener = captive_portal::tls::TlsListener::bind("127.0.0.1:0", server_cfg)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
    let server = tokio::spawn(async move {
        use axum::serve::ListenerExt;
        axum::serve(listener.tap_io(|_| {}), app).await
    });

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let resp = client
        .get(format!("https://{addr}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "pong");

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tls_server_config_rejette_un_fichier_manquant() {
    let err = captive_portal::tls::server_config("/nexistepas/cert.pem", "/nexistepas/key.pem");
    assert!(err.is_err());
}

#[test]
fn config_tls_exige_certificat_et_cle_ensemble() {
    let dir = std::env::temp_dir().join(format!("portail-tls-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("master.key");
    std::fs::write(
        &key_file,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    std::env::set_var("MASTER_KEY_FILE", key_file.to_str().unwrap());
    std::env::set_var("ADMIN_PASSWORD", "MotDePasseSolide-Test-2026!");
    std::env::set_var("PORTAL_TLS_CERT", "/tmp/cert-seul.pem");
    std::env::remove_var("PORTAL_TLS_KEY");
    let err = match captive_portal::config::AppConfig::from_env() {
        Err(e) => e,
        Ok(_) => panic!("certificat sans clé doit être rejeté"),
    };
    assert!(
        err.to_string().contains("PORTAL_TLS_KEY"),
        "l'erreur doit viser la paire TLS, pas autre chose : {err}"
    );
    std::env::remove_var("PORTAL_TLS_CERT");
    std::env::remove_var("MASTER_KEY_FILE");
    std::env::remove_var("ADMIN_PASSWORD");
    let _ = std::fs::remove_dir_all(&dir);
}
