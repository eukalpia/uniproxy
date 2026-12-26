//! What the runtime sees of the ACME tasks, and what it may ask them to do: `acme status`,
//! `acme renew` and `acme challenge_ready`. The task keeps the rows; the commands read them and
//! leave requests for the task, which runs one order at a time.

use std::sync::{Arc, RwLock};

use crate::dns01::DnsChallenges;

/// One certificate under ACME, as `acme status` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRow {
    /// The certificate's name in the configuration.
    pub name: String,
    /// The `acme` section it uses; `tls` for the global one.
    pub section: String,
    /// A task for it is running now.
    pub running: bool,
    /// Expiry, seconds since the epoch, when there is a certificate.
    pub expires: Option<i64>,
    /// When the next task is due, seconds since the epoch.
    pub scheduled: Option<i64>,
    /// Whether the certificate is issued with dns-01 (`challenge_ready` applies).
    pub dns01: bool,
}

#[derive(Default)]
struct State {
    rows: Vec<CertRow>,
    renew: Vec<String>,
    dns: DnsChallenges,
}

/// Shared by the ACME tasks and the runtime. Clones share the state; the lock is held only for
/// copies, never across a request to a CA.
#[derive(Clone, Default)]
pub struct Control {
    inner: Arc<RwLock<State>>,
}

impl Control {
    /// A control for the certificates in `rows`.
    pub fn new(rows: Vec<CertRow>) -> Control {
        Control { inner: Arc::new(RwLock::new(State { rows, renew: Vec::new(), dns: DnsChallenges::new() })) }
    }

    /// The rows, in configuration order.
    pub fn rows(&self) -> Vec<CertRow> {
        self.read().rows.clone()
    }

    /// Changes the row of `name`, if there is one.
    pub fn update(&self, name: &str, f: impl FnOnce(&mut CertRow)) {
        let mut s = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(row) = s.rows.iter_mut().find(|r| r.name == name) {
            f(row);
        }
    }

    /// `acme renew <name>`: asks the task for a new order. Refused for a certificate that is not
    /// under ACME, and for one whose task is running or already asked.
    pub fn request_renew(&self, name: &str) -> Result<String, String> {
        let mut s = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let Some(row) = s.rows.iter().find(|r| r.name == name) else {
            return Err(format!("{name} is not a certificate with ACME (see acme status)."));
        };
        if row.running || s.renew.iter().any(|n| n == name) {
            return Err(format!("A task is already running for {name}."));
        }
        s.renew.push(name.to_string());
        Ok(format!("Task started for {name}."))
    }

    /// The names the runtime asked to renew, taken off the queue.
    pub fn take_renew_requests(&self) -> Vec<String> {
        std::mem::take(&mut self.inner.write().unwrap_or_else(|e| e.into_inner()).renew)
    }

    /// The TXT records the ACME tasks publish.
    pub fn dns(&self) -> DnsChallenges {
        self.read().dns.clone()
    }

    /// `acme challenge_ready <name> domain <domain>`: the TXT record of `domain` (`example.com`, or
    /// `*.example.com` for the wildcard) is there. Returns how many of this certificate still wait.
    pub fn challenge_ready(&self, name: &str, domain: &str) -> Result<usize, String> {
        let s = self.read();
        let Some(row) = s.rows.iter().find(|r| r.name == name) else {
            return Err(format!("{name} is not a certificate with ACME (see acme status)."));
        };
        if !row.dns01 {
            return Err(format!("{name} is not configured with challenge dns-01."));
        }
        if !s.dns.set_ready_identifier(name, domain) {
            return Err(format!("No TXT record is waiting for {domain}."));
        }
        Ok(s.dns.waiting(name))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, dns01: bool) -> CertRow {
        CertRow { name: name.into(), section: "tls".into(), running: false, expires: None, scheduled: None, dns01 }
    }

    #[test]
    fn renew_is_queued_once_and_refused_for_strangers_and_running_tasks() {
        let c = Control::new(vec![row("a.pem", false), row("b.pem", false)]);
        assert!(c.request_renew("a.pem").is_ok());
        assert!(c.request_renew("a.pem").is_err(), "already asked for");
        assert!(c.request_renew("zz.pem").is_err(), "not a certificate with ACME");
        c.update("b.pem", |r| r.running = true);
        assert!(c.request_renew("b.pem").is_err(), "a task is running for it");
        assert_eq!(c.take_renew_requests(), vec!["a.pem".to_string()]);
        assert!(c.take_renew_requests().is_empty());
    }

    #[test]
    fn challenge_ready_marks_the_identifier_and_counts_what_waits() {
        let c = Control::new(vec![row("a.pem", true), row("h.pem", false)]);
        c.dns().insert("a.pem", "a.example.com", "k1").unwrap();
        c.dns().insert("a.pem", "*.a.example.com", "k2").unwrap();
        assert_eq!(c.challenge_ready("a.pem", "*.a.example.com"), Ok(1));
        assert_eq!(c.challenge_ready("a.pem", "a.example.com"), Ok(0));
        assert!(c.challenge_ready("a.pem", "other.example").is_err());
        assert!(c.challenge_ready("h.pem", "a.example.com").is_err(), "not dns-01");
    }
}
