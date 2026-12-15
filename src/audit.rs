use crate::db::now_ts;
use sqlx::SqlitePool;
use tracing::info;

const FACILITY_USER: u8 = 1;
const SEVERITY_INFO: u8 = 6;

fn sanitize(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned.chars().take(512).collect()
}

pub async fn log_event(
    pool: &SqlitePool,
    syslog_host: Option<&str>,
    actor: &str,
    action: &str,
    details: &str,
) {
    let (actor, action, details) = (sanitize(actor), sanitize(action), sanitize(details));
    let _ = sqlx::query("INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)")
        .bind(now_ts())
        .bind(&actor)
        .bind(&action)
        .bind(&details)
        .execute(pool)
        .await;

    info!(target: "audit", actor = %actor, action = %action, details = %details, "Événement d'audit");

    if let Some(addr) = syslog_host {
        let pri = FACILITY_USER * 8 + SEVERITY_INFO;
        let msg = format!("<{pri}>portail: actor={actor} action={action} details={details}");
        if let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
            let _ = sock.send_to(msg.as_bytes(), addr).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_strips_control_chars() {
        assert_eq!(sanitize("a\nb\tc"), "a b c");
        assert_eq!(sanitize("normal"), "normal");
    }

    #[test]
    fn test_sanitize_truncates() {
        let long = "x".repeat(1000);
        assert_eq!(sanitize(&long).len(), 512);
    }
}
