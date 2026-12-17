use anyhow::Result;
use sqlx::any::AnyPoolOptions;

/// Pool de base de données multi-backend : SQLite (défaut) ou PostgreSQL
pub type DbPool = sqlx::AnyPool;

static INSTALL_ANY_DRIVERS: std::sync::Once = std::sync::Once::new();

pub fn ensure_any_drivers() {
    INSTALL_ANY_DRIVERS.call_once(|| {
        sqlx::any::install_default_drivers();
    });
}

pub const SQLITE_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");
pub const POSTGRES_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{error, info};

pub fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Convertit une date civile (proleptic Gregorian) en jours depuis l'époque Unix.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Convertit un nombre de jours depuis l'époque Unix (UTC) en date civile (proleptic Gregorian).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse un champ datetime-local HTML ("YYYY-MM-DDTHH:MM") en timestamp Unix.
pub fn parse_datetime_local(s: &str) -> Option<i64> {
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let mut t = time.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let minute: i64 = t.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60)
}

/// Ouvre une base SQLite (créée si absente) : DB_PATH
pub async fn init_db(db_path: &str) -> Result<DbPool> {
    init_db_from_url(&format!("sqlite://{db_path}?mode=rwc")).await
}

static DB_KIND: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// Traduit les placeholders `?` (SQLite) en `$n` (PostgreSQL) selon le backend
/// actif : le driver `Any` de sqlx ne fait pas cette conversion. La réécriture
/// est purement syntaxique (ordre des paramètres inchangé, aucune donnée
/// dynamique injectée).
pub fn q(query: &'static str) -> sqlx::SqlStr {
    if DB_KIND.get() == Some(&"postgres") {
        let mut out = String::with_capacity(query.len() + 8);
        let mut n = 1;
        for c in query.chars() {
            if c == '?' {
                out.push('$');
                out.push_str(&n.to_string());
                n += 1;
            } else {
                out.push(c);
            }
        }
        sqlx::SqlSafeStr::into_sql_str(sqlx::AssertSqlSafe(out))
    } else {
        sqlx::SqlStr::from_static(query)
    }
}

/// Backend actif : `true` si PostgreSQL (initialisé par `init_db_from_url`).
pub fn on_postgres() -> bool {
    DB_KIND.get() == Some(&"postgres")
}

/// Comme `q`, pour une requête construite dynamiquement (ex. suffixe
/// `FOR UPDATE SKIP LOCKED`). L'appelant garantit qu'aucune donnée
/// utilisateur n'est interpolée : utiliser des bind parameters sinon.
pub fn q_dyn(query: String) -> sqlx::SqlStr {
    sqlx::SqlSafeStr::into_sql_str(sqlx::AssertSqlSafe(query))
}

/// Ouvre une base depuis une URL : `sqlite://chemin` ou `postgres://…` (DATABASE_URL).
/// Les pragmas SQLite sont posés à chaque nouvelle connexion du pool.
pub async fn init_db_from_url(url: &str) -> Result<DbPool> {
    ensure_any_drivers();
    let is_sqlite = url.starts_with("sqlite");
    let _ = DB_KIND.set(if is_sqlite { "sqlite" } else { "postgres" });
    let mut opts = AnyPoolOptions::new().max_connections(5);
    if is_sqlite {
        opts = opts.after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query(crate::db::q("PRAGMA journal_mode=WAL"))
                    .execute(&mut *conn)
                    .await?;
                sqlx::query(crate::db::q("PRAGMA foreign_keys=ON"))
                    .execute(&mut *conn)
                    .await?;
                sqlx::query(crate::db::q("PRAGMA busy_timeout=5000"))
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        });
    }
    let pool = opts.connect(url).await?;
    let migrator: &sqlx::migrate::Migrator = if is_sqlite {
        &SQLITE_MIGRATOR
    } else {
        &POSTGRES_MIGRATOR
    };
    migrator.run(&pool).await?;
    Ok(pool)
}

/// Pool de test : SQLite en mémoire, une seule connexion (les bases :memory:
/// sont par connexion)
#[cfg(test)]
pub async fn test_pool() -> DbPool {
    ensure_any_drivers();
    let _ = DB_KIND.set("sqlite");
    AnyPoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap()
}

pub async fn get_setting(pool: &DbPool, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>(crate::db::q("SELECT value FROM settings WHERE key = ?"))
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

pub async fn set_setting(pool: &DbPool, key: &str, value: &str) -> Result<()> {
    sqlx::query(crate::db::q(
        "INSERT INTO settings (key, value, is_encrypted) VALUES (?, ?, 0)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    ))
    .bind(key)
    .bind(value)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn set_setting_encrypted(
    pool: &DbPool,
    key: &str,
    value: &str,
    master_key: &[u8; 32],
) -> Result<()> {
    let encrypted = crate::crypto::encrypt_secret(value, master_key)?;
    sqlx::query(crate::db::q(
        "INSERT INTO settings (key, value, is_encrypted) VALUES (?, ?, 1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, is_encrypted = 1",
    ))
    .bind(key)
    .bind(&encrypted)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_setting_decrypted(
    pool: &DbPool,
    key: &str,
    master_key: &[u8; 32],
) -> Option<String> {
    let (value, is_encrypted): (String, i64) = sqlx::query_as(crate::db::q(
        "SELECT value, is_encrypted FROM settings WHERE key = ?",
    ))
    .bind(key)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    if is_encrypted == 1 {
        crate::crypto::decrypt_secret(&value, master_key).ok()
    } else {
        Some(value)
    }
}

/// Tâche de fond RGPD : purge automatique des sessions expirées
pub fn spawn_gdpr_purge_task(pool: DbPool, retention_extra_sec: i64, audit_retention_sec: i64) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            interval.tick().await;
            let cutoff = now_ts() - retention_extra_sec;
            match sqlx::query(crate::db::q("DELETE FROM sessions WHERE expires_at < ?"))
                .bind(cutoff)
                .execute(&pool)
                .await
            {
                Ok(res) if res.rows_affected() > 0 => {
                    info!(
                        purged = res.rows_affected(),
                        "Purge RGPD des sessions expirées effectuée"
                    );
                }
                Err(e) => error!(error = %e, "Échec de la purge RGPD"),
                _ => {}
            }
            let audit_cutoff = now_ts() - audit_retention_sec;
            match sqlx::query(crate::db::q("DELETE FROM audit_log WHERE ts < ?"))
                .bind(audit_cutoff)
                .execute(&pool)
                .await
            {
                Ok(res) if res.rows_affected() > 0 => {
                    info!(
                        purged = res.rows_affected(),
                        "Purge du journal d'audit effectuée"
                    );
                }
                Err(e) => error!(error = %e, "Échec de la purge du journal d'audit"),
                _ => {}
            }
            let newsletter_days: i64 = sqlx::query_scalar(crate::db::q(
                "SELECT value FROM settings WHERE key = 'newsletter_retention_days'",
            ))
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten()
            .and_then(|v: String| v.parse().ok())
            .unwrap_or(365)
            .clamp(1, 3650);
            match sqlx::query(crate::db::q(
                "DELETE FROM newsletter WHERE consented_at < ?",
            ))
            .bind(now_ts() - newsletter_days * 86_400)
            .execute(&pool)
            .await
            {
                Ok(res) if res.rows_affected() > 0 => {
                    info!(
                        purged = res.rows_affected(),
                        "Purge des consentements newsletter expirés effectuée"
                    );
                }
                Err(e) => error!(error = %e, "Échec de la purge newsletter"),
                _ => {}
            }
            match sqlx::query(crate::db::q(
                "DELETE FROM admin_sessions WHERE last_seen < ?",
            ))
            .bind(now_ts() - 86400)
            .execute(&pool)
            .await
            {
                Ok(res) if res.rows_affected() > 0 => {
                    info!(
                        purged = res.rows_affected(),
                        "Purge des sessions admin expirées effectuée"
                    );
                }
                Err(e) => error!(error = %e, "Échec de la purge des sessions admin"),
                _ => {}
            }
            match sqlx::query(crate::db::q(
                "DELETE FROM pending_authorizations WHERE expires_at < ?",
            ))
            .bind(now_ts() - 86400)
            .execute(&pool)
            .await
            {
                Ok(res) if res.rows_affected() > 0 => {
                    info!(
                        purged = res.rows_affected(),
                        "Purge des autorisations en attente effectuée"
                    );
                }
                Err(e) => error!(error = %e, "Échec de la purge des autorisations en attente"),
                _ => {}
            }
            match sqlx::query(crate::db::q(
                "DELETE FROM rate_limit WHERE window_start < ?",
            ))
            .bind(now_ts() / RATE_LIMIT_WINDOW_SEC - 2)
            .execute(&pool)
            .await
            {
                Ok(res) if res.rows_affected() > 0 => {
                    info!(
                        purged = res.rows_affected(),
                        "Purge des fenêtres de rate limiting effectuée"
                    );
                }
                Err(e) => error!(error = %e, "Échec de la purge du rate limiting"),
                _ => {}
            }
        }
    });
}

/// Fenêtre (en secondes) des compteurs de rate limiting stockés en base
pub const RATE_LIMIT_WINDOW_SEC: i64 = 60;

/// Vérification du rate limiting en base, fenêtre fixe de `window_sec` secondes.
/// Retourne false si la limite `max` est dépassée pour (namespace, identity).
/// Échoue ouvert en cas d'erreur de base de données.
/// Incrémente le compteur et retourne sa valeur dans la fenêtre courante
pub async fn rate_limit_hit(
    pool: &DbPool,
    namespace: &str,
    identity: &str,
    window_sec: i64,
) -> i64 {
    let now = now_ts();
    let window_start = now.div_euclid(window_sec);
    let key = format!("{namespace}:{identity}");
    let count: Option<i64> = sqlx::query_scalar(crate::db::q(
        "INSERT INTO rate_limit (key, window_start, count) VALUES (?, ?, 1)
         ON CONFLICT(key, window_start) DO UPDATE SET count = rate_limit.count + 1
         RETURNING count",
    ))
    .bind(&key)
    .bind(window_start)
    .fetch_one(pool)
    .await
    .ok();
    match count {
        Some(c) => c,
        None => {
            error!(key = %key, "Rate limiting indisponible : échec ouvert");
            0
        }
    }
}

pub async fn check_rate_limit(
    pool: &DbPool,
    namespace: &str,
    identity: &str,
    max: u32,
    window_sec: i64,
) -> bool {
    rate_limit_hit(pool, namespace, identity, window_sec).await <= max as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_datetime_local_epoch() {
        assert_eq!(parse_datetime_local("1970-01-01T00:00"), Some(0));
        assert_eq!(
            parse_datetime_local("2000-03-01T00:00"),
            Some(11017 * 86400)
        );
        assert_eq!(
            parse_datetime_local("2026-12-15T12:30"),
            Some(days_from_civil(2026, 12, 15) * 86400 + 12 * 3600 + 30 * 60)
        );
    }

    #[test]
    fn test_parse_datetime_local_invalid() {
        assert_eq!(parse_datetime_local("2026-13-01T00:00"), None);
        assert_eq!(parse_datetime_local("2026-12-15"), None);
        assert_eq!(parse_datetime_local("abc"), None);
        assert_eq!(parse_datetime_local("2026-12-15T25:00"), None);
    }

    #[tokio::test]
    async fn test_check_rate_limit_blocks_after_max() {
        let pool = test_pool().await;
        SQLITE_MIGRATOR.run(&pool).await.unwrap();
        for _ in 0..3 {
            assert!(check_rate_limit(&pool, "test", "1.2.3.4", 3, 60).await);
        }
        assert!(!check_rate_limit(&pool, "test", "1.2.3.4", 3, 60).await);
        assert!(check_rate_limit(&pool, "test", "5.6.7.8", 3, 60).await);
        assert!(check_rate_limit(&pool, "autre-namespace", "1.2.3.4", 3, 60).await);
    }
}
