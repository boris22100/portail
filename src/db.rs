use anyhow::Result;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
    SqlitePool,
};
use std::{
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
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

pub async fn init_db(db_path: &str) -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{db_path}"))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(opts)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO settings (key, value, is_encrypted) VALUES (?, ?, 0)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn set_setting_encrypted(
    pool: &SqlitePool,
    key: &str,
    value: &str,
    master_key: &[u8; 32],
) -> Result<()> {
    let encrypted = crate::crypto::encrypt_secret(value, master_key)?;
    sqlx::query(
        "INSERT INTO settings (key, value, is_encrypted) VALUES (?, ?, 1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, is_encrypted = 1",
    )
    .bind(key)
    .bind(&encrypted)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_setting_decrypted(
    pool: &SqlitePool,
    key: &str,
    master_key: &[u8; 32],
) -> Option<String> {
    let (value, is_encrypted): (String, i64) =
        sqlx::query_as("SELECT value, is_encrypted FROM settings WHERE key = ?")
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
pub fn spawn_gdpr_purge_task(pool: SqlitePool, retention_extra_sec: i64, audit_retention_sec: i64) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            interval.tick().await;
            let cutoff = now_ts() - retention_extra_sec;
            match sqlx::query("DELETE FROM sessions WHERE expires_at < ?")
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
            match sqlx::query("DELETE FROM audit_log WHERE ts < ?")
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
        }
    });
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
}
