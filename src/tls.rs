//! TLS natif pour les serveurs portail et admin.
//!
//! Activé par les paires de variables PORTAL_TLS_CERT/PORTAL_TLS_KEY et
//! ADMIN_TLS_CERT/ADMIN_TLS_KEY (certificat et clé privée au format PEM).
//! Utile derrière un reverse proxy exigeant un amont HTTPS (Pangolin avec
//! « Activer TLS », Traefik, Caddy, Nginx…) : le portail présente alors un
//! certificat auto-signé dont le SNI correspond au domaine public, validé
//! côté proxy par insecureSkipVerify (défaut Pangolin) ou vérifié si un
//! certificat réel est fourni.

use anyhow::{Context, Result};
use std::{
    fs,
    io::{self, BufReader},
    sync::Arc,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{rustls, TlsAcceptor};

/// Construit la configuration TLS serveur depuis des fichiers PEM
/// (certificat + clé privée). Fail-fast : erreur si un fichier est
/// illisible ou si la paire est invalide.
pub fn server_config(cert_path: &str, key_path: &str) -> Result<rustls::ServerConfig> {
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Protocoles TLS par défaut indisponibles")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .with_context(|| format!("Paire certificat/clé TLS invalide ({cert_path}, {key_path})"))
}

fn load_certs(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let file = fs::File::open(path)
        .with_context(|| format!("Impossible de lire le certificat TLS : {path}"))?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<io::Result<Vec<_>>>()
        .with_context(|| format!("Lecture du certificat PEM échouée : {path}"))?;
    anyhow::ensure!(!certs.is_empty(), "Aucun certificat PEM dans {path}");
    Ok(certs)
}

fn load_key(path: &str) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    let file =
        fs::File::open(path).with_context(|| format!("Impossible de lire la clé TLS : {path}"))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("Lecture de la clé PEM échouée : {path}"))?
        .with_context(|| format!("Aucune clé privée PEM dans {path}"))
}

/// Listener TLS tolérant : un handshake échoué (sonde, scan de port, client
/// non TLS) est journalisé puis ignoré au lieu d'arrêter axum::serve.
pub struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl TlsListener {
    pub async fn bind(addr: &str, server_cfg: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        Ok(Self {
            tcp: TcpListener::bind(addr).await?,
            acceptor: TlsAcceptor::from(server_cfg),
        })
    }

    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.tcp.local_addr()
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, peer) = match self.tcp.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    tracing::warn!(error = %e, "accept TCP échoué, nouvelle tentative");
                    continue;
                }
            };
            match self.acceptor.accept(tcp).await {
                Ok(tls) => return (tls, peer),
                Err(e) => {
                    tracing::warn!(%peer, error = %e, "Handshake TLS échoué : connexion ignorée")
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

/// Configuration cliente TLS sans validation de certificat, réservée au
/// healthcheck interne : auto-connexion de l'image sur son propre serveur
/// admin, dont le certificat peut être auto-signé.
pub fn insecure_client_config() -> rustls::ClientConfig {
    #[derive(Debug)]
    struct NoVerify;

    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            #[allow(deprecated)]
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("Protocoles TLS par défaut indisponibles")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth()
}
