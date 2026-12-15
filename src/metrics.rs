use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Metrics {
    portal_auth_ok: AtomicU64,
    portal_auth_failed: AtomicU64,
    portal_auth_rate_limited: AtomicU64,
    admin_login_ok: AtomicU64,
    admin_login_failed: AtomicU64,
}

impl Metrics {
    pub fn portal_auth_ok(&self) {
        self.portal_auth_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn portal_auth_failed(&self) {
        self.portal_auth_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn portal_auth_rate_limited(&self) {
        self.portal_auth_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn admin_login_ok(&self) {
        self.admin_login_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn admin_login_failed(&self) {
        self.admin_login_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render(&self, active_sessions: u64) -> String {
        format!(
            "# HELP portail_auth_total Tentatives d'authentification au portail invité\n\
             # TYPE portail_auth_total counter\n\
             portail_auth_total{{result=\"ok\"}} {}\n\
             portail_auth_total{{result=\"failed\"}} {}\n\
             portail_auth_total{{result=\"rate_limited\"}} {}\n\
             # HELP portail_admin_login_total Tentatives de connexion à l'administration\n\
             # TYPE portail_admin_login_total counter\n\
             portail_admin_login_total{{result=\"ok\"}} {}\n\
             portail_admin_login_total{{result=\"failed\"}} {}\n\
             # HELP portail_sessions_active Sessions invités actives\n\
             # TYPE portail_sessions_active gauge\n\
             portail_sessions_active {}\n",
            self.portal_auth_ok.load(Ordering::Relaxed),
            self.portal_auth_failed.load(Ordering::Relaxed),
            self.portal_auth_rate_limited.load(Ordering::Relaxed),
            self.admin_login_ok.load(Ordering::Relaxed),
            self.admin_login_failed.load(Ordering::Relaxed),
            active_sessions,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_contains_counters() {
        let m = Metrics::default();
        m.portal_auth_ok();
        m.portal_auth_ok();
        m.admin_login_failed();
        let text = m.render(7);
        assert!(text.contains("portail_auth_total{result=\"ok\"} 2"));
        assert!(text.contains("portail_admin_login_total{result=\"failed\"} 1"));
        assert!(text.contains("portail_sessions_active 7"));
    }
}
