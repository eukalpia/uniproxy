//! Certificates from an ACME authority, for the sites with `tls: auto`.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use uniproxy_acme::{AcmeClient, AcmeConfig, ChallengeStore, RootsChoice, needs_renewal, pair_paths};
use uniproxy_config::model::GlobalTls;
use uniproxy_rt::{self as rt, note};
use uniproxy_tls::ListenerCerts;

const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
const RECHECK: Duration = Duration::from_secs(12 * 3600);
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(10 * 60);

pub(crate) struct Acme {
    pub(crate) challenges: ChallengeStore,
    names: Vec<String>,
    storage: PathBuf,
    ca: String,
    email: Option<String>,
    certs: ListenerCerts,
}

fn default_storage() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(h) => Path::new(&h).join(".local/share/uniproxy"),
        None => PathBuf::from("/var/lib/uniproxy"),
    }
}

/// Can a public CA issue a certificate for `host`? Like Caddy: not for IP literals,
/// single-label names, `localhost`, or reserved/special-use zones (RFC 2606, 6761, 8375).
pub(super) fn publicly_certifiable(host: &str) -> bool {
    const RESERVED: &[&str] = &[
        "test",
        "example",
        "invalid",
        "localhost",
        "local",
        "internal",
        "lan",
        "home.arpa",
        "onion",
    ];
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() || h.starts_with('[') || !h.contains('.') {
        return false;
    }
    !RESERVED
        .iter()
        .any(|z| h == *z || h.ends_with(&format!(".{z}")))
}

/// The certificate chain and the key of `name` as they are now (see `uniproxy_acme::pair_paths`).
fn cert_files(storage: &Path, name: &str) -> (PathBuf, PathBuf) {
    pair_paths(&storage.join(name))
}

/// Takes the ACME certificates already on disk. A damaged pair is issued again by the next
/// round.
fn serve_auto(certs: &ListenerCerts, auto: &[String], storage: &Path) {
    for name in auto {
        let (cp, kp) = cert_files(storage, name);
        if let (Ok(c), Ok(k)) = (std::fs::read(&cp), std::fs::read(&kp))
            && let Err(e) = certs.add(&cp.display().to_string(), &c, &k, std::slice::from_ref(name))
        {
            note!("warning: {}: {e}; it will be issued again", cp.display());
        }
    }
}

impl Acme {
    /// For the sites `names`. Those with a certificate from before are served at once (after
    /// the caller publishes them).
    pub(super) fn new(names: Vec<String>, tls: &GlobalTls, certs: ListenerCerts) -> Acme {
        let storage = tls.storage.clone().unwrap_or_else(default_storage);
        serve_auto(&certs, &names, &storage);
        Acme {
            challenges: ChallengeStore::new(),
            names,
            storage,
            ca: tls.acme_ca.clone().unwrap_or_else(|| LETS_ENCRYPT.to_string()),
            email: tls.acme_email.clone(),
            certs,
        }
    }

    /// Issues missing or expiring certificates forever; swaps them in as they arrive.
    /// Runs on one event-loop thread.
    pub(crate) async fn run(self) {
        loop {
            let ok = self.round().await;
            rt::sleep(if ok { RECHECK } else { RETRY_AFTER_ERROR }).await;
        }
    }

    async fn round(&self) -> bool {
        let mut client: Option<AcmeClient> = None;
        let mut all_ok = true;
        let mut changed = false;
        for name in &self.names {
            let (cp, _) = cert_files(&self.storage, name);
            let fresh = std::fs::read(&cp).is_ok_and(|pem| !needs_renewal(&pem, SystemTime::now()));
            if fresh {
                continue;
            }
            if client.is_none() {
                let mut cfg = AcmeConfig::new(
                    self.ca.clone(),
                    self.storage.clone(),
                    self.challenges.clone(),
                );
                cfg.contact = self.email.iter().map(|e| format!("mailto:{e}")).collect();
                // Test CAs (Pebble, a private ACME server) bring their own root.
                cfg.roots = match std::env::var_os("UNIPROXY_ACME_CA_ROOT") {
                    Some(p) => match std::fs::read(&p) {
                        Ok(pem) => RootsChoice::CustomCaPem(pem),
                        Err(e) => {
                            note!(
                                "acme: UNIPROXY_ACME_CA_ROOT {}: {e}",
                                Path::new(&p).display()
                            );
                            return false;
                        }
                    },
                    None => RootsChoice::WebPki,
                };
                cfg.agree_to_terms = true;
                match AcmeClient::new(cfg).await {
                    Ok(c) => client = Some(c),
                    Err(e) => {
                        note!("acme: account at {}: {e}", self.ca);
                        return false;
                    }
                }
            }
            let c = client.as_mut().expect("client");
            match c.issue(&[name.as_str()]).await {
                Ok(_) => {
                    note!("acme: certificate for {name} issued");
                    changed = true;
                }
                Err(e) => {
                    note!("acme: {name}: {e}");
                    all_ok = false;
                }
            }
        }
        if changed {
            serve_auto(&self.certs, &self.names, &self.storage);
            self.certs.publish();
        }
        all_ok
    }
}

#[cfg(test)]
mod tests {
    use super::publicly_certifiable as ok;

    #[test]
    fn only_public_names_get_acme_certificates() {
        for good in [
            "example.com",
            "www.example.co.uk",
            "a.b.c.dev",
            "EXAMPLE.ORG.",
        ] {
            assert!(ok(good), "{good}");
        }
        for bad in [
            "localhost",
            "a.test",
            "x.localhost",
            "printer.local",
            "app.internal",
            "nas.lan",
            "box.home.arpa",
            "10.0.0.1",
            "::1",
            "[::1]",
            "intranet",
            "foo.example",
            "x.invalid",
            "abc.onion",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }
}
