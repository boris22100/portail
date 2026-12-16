use crate::db::now_ts;
use crate::db::DbPool;
use crate::drivers::{AuthGrant, CaptiveDriver, GuestRequest};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{error, info, warn};

/// Santé du driver contrôleur Wi-Fi, mise à jour à chaque appel
#[derive(Default)]
pub struct DriverHealth {
    pub last_ok_at: Option<i64>,
    pub last_error: Option<String>,
    pub last_error_at: Option<i64>,
    pub consecutive_failures: u32,
}

impl DriverHealth {
    pub fn record_ok(&mut self) {
        self.last_ok_at = Some(now_ts());
        self.last_error = None;
        self.last_error_at = None;
        self.consecutive_failures = 0;
    }

    pub fn record_failure(&mut self, err: &str) {
        self.last_error = Some(err.chars().take(300).collect());
        self.last_error_at = Some(now_ts());
        self.consecutive_failures += 1;
    }

    pub fn degraded(&self) -> bool {
        self.last_error.is_some()
    }
}

/// Envoie une notification webhook (fire-and-forget, timeout 5 s)
pub async fn send_webhook(
    webhook_url: Option<&str>,
    webhook_token: Option<&str>,
    event: &str,
    details: serde_json::Value,
) {
    let Some(url) = webhook_url else {
        return;
    };
    let payload = json!({
        "event": event,
        "ts": now_ts(),
        "details": details,
    });
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "Client webhook indisponible");
            return;
        }
    };
    let mut req = client
        .post(url)
        .header("X-Portail-Event", event)
        .json(&payload);
    if let Some(token) = webhook_token.filter(|t| !t.is_empty()) {
        req = req.bearer_auth(token);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => warn!(
            status = %resp.status(),
            event,
            "Webhook non acquitté (2xx attendu)"
        ),
        Err(e) => warn!(error = %e, event, "Échec de l'envoi du webhook"),
    }
}

/// File d'attente des autorisations à rejouer quand le contrôleur revient
pub async fn enqueue_pending_authorization(
    pool: &DbPool,
    req: &GuestRequest,
    grant: &AuthGrant,
    expires_at: i64,
) {
    let extras = if req.extras.is_empty() {
        None
    } else {
        serde_json::to_string(&req.extras).ok()
    };
    let res = sqlx::query(
        crate::db::q("INSERT INTO pending_authorizations
         (client_mac, ap_mac, site, duration_minutes, up_kbps, down_kbps, quota_mb, created_at, expires_at, extras)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
    )
    .bind(&req.client_mac)
    .bind(&req.ap_mac)
    .bind(&req.site)
    .bind(grant.duration_minutes as i64)
    .bind(grant.up_kbps.map(|v| v as i64))
    .bind(grant.down_kbps.map(|v| v as i64))
    .bind(grant.quota_mb.map(|v| v as i64))
    .bind(now_ts())
    .bind(expires_at)
    .bind(&extras)
    .execute(pool)
    .await;
    if let Err(e) = res {
        error!(error = %e, mac = %req.client_mac, "Échec de mise en file d'autorisation");
    }
}

/// Tâche de fond : rejoue les autorisations en attente tant que la session n'a pas expiré
pub fn spawn_driver_retry_task(
    pool: crate::db::DbPool,
    driver: Arc<dyn CaptiveDriver>,
    health: Arc<Mutex<DriverHealth>>,
    webhook_url: Option<String>,
    webhook_token: Option<String>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            type PendingRow = (
                i64,
                String,
                Option<String>,
                String,
                i64,
                Option<i64>,
                Option<i64>,
                Option<i64>,
                i64,
                Option<String>,
            );
            for _ in 0..20 {
                let claim_sql = if crate::db::on_postgres() {
                    crate::db::q_dyn(
                        "UPDATE pending_authorizations SET claimed_at = ?
                         WHERE id = (
                           SELECT id FROM pending_authorizations
                           WHERE expires_at > ? AND (claimed_at IS NULL OR claimed_at < ? - 120)
                           ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED
                         )
                         RETURNING id, client_mac, ap_mac, site, duration_minutes, up_kbps, down_kbps, quota_mb, expires_at, extras"
                            .to_string(),
                    )
                } else {
                    crate::db::q_dyn(
                        "UPDATE pending_authorizations SET claimed_at = ?
                         WHERE id = (
                           SELECT id FROM pending_authorizations
                           WHERE expires_at > ? AND (claimed_at IS NULL OR claimed_at < ? - 120)
                           ORDER BY created_at LIMIT 1
                         )
                         RETURNING id, client_mac, ap_mac, site, duration_minutes, up_kbps, down_kbps, quota_mb, expires_at, extras"
                            .to_string(),
                    )
                };
                let row: Option<PendingRow> = sqlx::query_as(claim_sql)
                    .bind(now_ts())
                    .bind(now_ts())
                    .bind(now_ts())
                    .fetch_optional(&pool)
                    .await
                    .unwrap_or(None);
                let Some((id, mac, ap, site, dur, up, down, quota, _expires_at, extras)) = row
                else {
                    break;
                };
                let req = GuestRequest {
                    client_mac: mac.clone(),
                    ap_mac: ap,
                    site: site.clone(),
                    extras: extras
                        .and_then(|raw| serde_json::from_str(&raw).ok())
                        .unwrap_or_default(),
                };
                let grant = AuthGrant {
                    duration_minutes: dur as u32,
                    up_kbps: up.map(|v| v as u32),
                    down_kbps: down.map(|v| v as u32),
                    quota_mb: quota.map(|v| v as u32),
                };
                match driver.authorize(&req, &grant).await {
                    Ok(()) => {
                        let _ = sqlx::query(crate::db::q(
                            "DELETE FROM pending_authorizations WHERE id = ?",
                        ))
                        .bind(id)
                        .execute(&pool)
                        .await;
                        if let Ok(mut h) = health.lock() {
                            h.record_ok();
                        }
                        info!(mac = %mac, "Autorisation rejouée avec succès après interruption du contrôleur");
                        send_webhook(
                            webhook_url.as_deref(),
                            webhook_token.as_deref(),
                            "pending_authorized",
                            json!({"mac": mac, "site": site}),
                        )
                        .await;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if let Ok(mut h) = health.lock() {
                            h.record_failure(&msg);
                        }
                        let _ = sqlx::query(
                            crate::db::q("UPDATE pending_authorizations SET attempts = attempts + 1, claimed_at = NULL WHERE id = ?"),
                        )
                        .bind(id)
                        .execute(&pool)
                        .await;
                        warn!(error = %msg, mac = %mac, "Nouvelle tentative d'autorisation échouée");
                    }
                }
            }
            let _ = sqlx::query(crate::db::q(
                "DELETE FROM pending_authorizations WHERE expires_at < ?",
            ))
            .bind(now_ts())
            .execute(&pool)
            .await;
        }
    });
}
