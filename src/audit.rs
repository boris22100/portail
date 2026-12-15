use crate::db::now_ts;
use crate::db::DbPool;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};

const FACILITY_USER: u8 = 1;
const SEVERITY_INFO: u8 = 6;

fn sanitize(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned.chars().take(512).collect()
}

#[derive(Clone, Copy, PartialEq)]
pub enum SyslogProto {
    Udp,
    Tcp,
}

#[derive(Clone, Copy, PartialEq)]
pub enum SyslogFormat {
    Rfc3164,
    Rfc5424,
}

/// Configuration d'export syslog, construite au démarrage depuis l'environnement
#[derive(Clone)]
pub struct SyslogConfig {
    pub host: String,
    pub proto: SyslogProto,
    pub format: SyslogFormat,
    pub tls: bool,
}

impl SyslogConfig {
    /// SYSLOG_HOST (host[:port]), SYSLOG_PROTO=udp|tcp, SYSLOG_FORMAT=rfc3164|rfc5424,
    /// SYSLOG_TLS=true|false (TCP uniquement).
    pub fn from_env() -> Option<Self> {
        let host = std::env::var("SYSLOG_HOST")
            .ok()
            .filter(|s| !s.is_empty())?;
        let proto = match std::env::var("SYSLOG_PROTO").as_deref() {
            Ok("tcp") => SyslogProto::Tcp,
            _ => SyslogProto::Udp,
        };
        let format = match std::env::var("SYSLOG_FORMAT").as_deref() {
            Ok("rfc5424") => SyslogFormat::Rfc5424,
            _ => SyslogFormat::Rfc3164,
        };
        let tls = std::env::var("SYSLOG_TLS")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);
        if tls && proto != SyslogProto::Tcp {
            warn!("SYSLOG_TLS exige SYSLOG_PROTO=tcp : TLS ignoré");
        }
        Some(Self {
            host,
            proto,
            format,
            tls: tls && proto == SyslogProto::Tcp,
        })
    }

    fn endpoint(&self, default_port: u16) -> String {
        if self.host.contains(':') {
            self.host.clone()
        } else {
            format!("{}:{default_port}", self.host)
        }
    }

    fn server_name(&self) -> Option<rustls::pki_types::ServerName<'static>> {
        let hostname = self
            .host
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&self.host);
        rustls::pki_types::ServerName::try_from(hostname.to_string())
            .ok()
            .map(|s| s.to_owned())
    }
}

/// Convertit un timestamp Unix en RFC 3339 UTC (sans dépendance chrono)
fn rfc3339(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Inverse de days_from_civil (algorithme de Howard Hinnant)
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn build_message(cfg: &SyslogConfig, ts: i64, actor: &str, action: &str, details: &str) -> String {
    let pri = FACILITY_USER * 8 + SEVERITY_INFO;
    match cfg.format {
        SyslogFormat::Rfc3164 => {
            format!("<{pri}>portail: actor={actor} action={action} details={details}")
        }
        SyslogFormat::Rfc5424 => {
            let msgid: String = action
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(32)
                .collect();
            format!("<{pri}>1 {ts_rfc3339} - portail - {msgid} - actor=\"{actor}\" details=\"{details}\"",
                ts_rfc3339 = rfc3339(ts))
        }
    }
}

async fn send_message(cfg: &SyslogConfig, msg: &str) {
    match cfg.proto {
        SyslogProto::Udp => {
            if let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                let _ = sock.send_to(msg.as_bytes(), cfg.endpoint(514)).await;
            }
        }
        SyslogProto::Tcp if cfg.tls => {
            let server_name = match cfg.server_name() {
                Some(n) => n,
                None => {
                    warn!(host = %cfg.host, "Nom de serveur TLS syslog invalide");
                    return;
                }
            };
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("Protocoles TLS par défaut indisponibles")
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let tcp = match tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect(cfg.endpoint(6514)),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    warn!(error = %e, "Connexion TCP syslog échouée");
                    return;
                }
                Err(_) => {
                    warn!("Connexion TCP syslog expirée");
                    return;
                }
            };
            let stream = match tokio::time::timeout(
                Duration::from_secs(5),
                connector.connect(server_name, tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    warn!(error = %e, "Handshake TLS syslog échoué");
                    return;
                }
                Err(_) => {
                    warn!("Handshake TLS syslog expiré");
                    return;
                }
            };
            write_framed(stream, msg).await;
        }
        SyslogProto::Tcp => {
            let stream = match tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect(cfg.endpoint(514)),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    warn!(error = %e, "Connexion TCP syslog échouée");
                    return;
                }
                Err(_) => {
                    warn!("Connexion TCP syslog expirée");
                    return;
                }
            };
            write_framed(stream, msg).await;
        }
    }
}

/// Encadrement non transparent (RFC 6587, octet counting) : "<len> message"
async fn write_framed(mut stream: impl tokio::io::AsyncWrite + Unpin, msg: &str) {
    let frame = format!("{} {}", msg.len(), msg);
    match tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(frame.as_bytes()).await?;
        stream.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!(error = %e, "Écriture syslog échouée"),
        Err(_) => warn!("Écriture syslog expirée"),
    }
}

pub async fn log_event(
    pool: &DbPool,
    syslog: Option<&SyslogConfig>,
    actor: &str,
    action: &str,
    details: &str,
) {
    let (actor, action, details) = (sanitize(actor), sanitize(action), sanitize(details));
    let ts = now_ts();
    let _ = sqlx::query(crate::db::q(
        "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)",
    ))
    .bind(ts)
    .bind(&actor)
    .bind(&action)
    .bind(&details)
    .execute(pool)
    .await;

    info!(target: "audit", actor = %actor, action = %action, details = %details, "Événement d'audit");

    if let Some(cfg) = syslog {
        let msg = build_message(cfg, ts, &actor, &action, &details);
        send_message(cfg, &msg).await;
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

    #[test]
    fn test_rfc3339_conversion() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(11017 * 86400), "2000-03-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn test_build_message_rfc5424() {
        let cfg = SyslogConfig {
            host: "syslog.exemple.fr:6514".into(),
            proto: SyslogProto::Tcp,
            format: SyslogFormat::Rfc5424,
            tls: true,
        };
        let msg = build_message(&cfg, 0, "admin", "login", "ip=1.2.3.4");
        assert!(msg.starts_with("<14>1 1970-01-01T00:00:00Z - portail - login - "));
        assert!(msg.contains("actor=\"admin\""));
        assert!(msg.contains("details=\"ip=1.2.3.4\""));
    }

    #[test]
    fn test_build_message_rfc3164() {
        let cfg = SyslogConfig {
            host: "syslog.exemple.fr".into(),
            proto: SyslogProto::Udp,
            format: SyslogFormat::Rfc3164,
            tls: false,
        };
        let msg = build_message(&cfg, 0, "admin", "login", "ip=1.2.3.4");
        assert_eq!(
            msg,
            "<14>portail: actor=admin action=login details=ip=1.2.3.4"
        );
    }

    #[test]
    fn test_endpoint_defaults() {
        let cfg = SyslogConfig {
            host: "syslog.exemple.fr".into(),
            proto: SyslogProto::Tcp,
            format: SyslogFormat::Rfc3164,
            tls: false,
        };
        assert_eq!(cfg.endpoint(514), "syslog.exemple.fr:514");
        assert!(cfg.server_name().is_some());
    }
}
