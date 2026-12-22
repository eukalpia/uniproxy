//! Certificates for the HTTPS listener: files from the config, and ACME for `tls: auto`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use uniproxy_acme::{AcmeClient, AcmeConfig, ChallengeStore, RootsChoice, needs_renewal};
use uniproxy_config::Config;
use uniproxy_config::model::TlsMode;
use uniproxy_rt as rt;
use uniproxy_tls::{CertStore, ReloadableCerts};

const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
const RECHECK: Duration = Duration::from_secs(12 * 3600);
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(10 * 60);

/// What the HTTPS side needs: the swappable store, plus ACME work if any site is `auto`.
pub struct Certs {
    pub resolver: Arc<ReloadableCerts>,
    pub acme: Option<Acme>,
    /// Sites served over HTTPS (certificate files, or ACME-eligible names).
    pub hosts: Vec<String>,
}

pub struct Acme {
    pub challenges: ChallengeStore,
    names: Vec<String>,
    manual: Vec<(Vec<u8>, Vec<u8>)>,
    storage: PathBuf,
    ca: String,
    email: Option<String>,
    resolver: Arc<ReloadableCerts>,
}

fn default_storage() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(h) => Path::new(&h).join(".local/share/uniproxy"),
        None => PathBuf::from("/var/lib/uniproxy"),
    }
}

/// Collects certificates. `None` when no site wants HTTPS.
pub fn load(config: &Config) -> Result<Option<Certs>, String> {
    let mut manual = Vec::new();
    let mut auto = Vec::new();
    let mut hosts = Vec::new();
    for site in &config.sites {
        match &site.tls {
            TlsMode::Manual { cert, key } => {
                hosts.push(site.host.clone());
                let c = std::fs::read(cert).map_err(|e| format!("{}: {e}", cert.display()))?;
                let k = std::fs::read(key).map_err(|e| format!("{}: {e}", key.display()))?;
                manual.push((c, k));
            }
            TlsMode::Auto if site.host == "*" => eprintln!(
                "uniproxy: note: site \"*\": there is no name to get a certificate for; serving HTTP only \
                 (set tls: {{ cert, key }} for HTTPS)"
            ),
            TlsMode::Auto if site.host.starts_with("*.") => eprintln!(
                "uniproxy: warning: site {}: wildcard certificates need DNS-01, which is not supported yet; \
                 give it tls: {{ cert, key }} or tls: off",
                site.host
            ),
            TlsMode::Auto if !publicly_certifiable(&site.host) => eprintln!(
                "uniproxy: note: site {}: no public certificate possible for this name; serving HTTP only \
                 (set tls: {{ cert, key }} for HTTPS)",
                site.host
            ),
            TlsMode::Auto => {
                hosts.push(site.host.clone());
                auto.push(site.host.clone());
            }
            TlsMode::Off => {}
        }
    }
    if manual.is_empty() && auto.is_empty() {
        return Ok(None);
    }
    let storage = config.tls.storage.clone().unwrap_or_else(default_storage);
    let store = build_store(&manual, &auto, &storage)?;
    let resolver = Arc::new(ReloadableCerts::new(store));
    let acme = (!auto.is_empty()).then(|| Acme {
        challenges: ChallengeStore::new(),
        names: auto,
        manual,
        storage,
        ca: config
            .tls
            .acme_ca
            .clone()
            .unwrap_or_else(|| LETS_ENCRYPT.to_string()),
        email: config.tls.acme_email.clone(),
        resolver: resolver.clone(),
    });
    Ok(Some(Certs {
        resolver,
        acme,
        hosts,
    }))
}

/// Can a public CA issue a certificate for `host`? Like Caddy: not for IP literals,
/// single-label names, `localhost`, or reserved/special-use zones (RFC 2606, 6761, 8375).
/// Whether the config serves HTTPS (some site has a certificate file or a public ACME name):
/// exactly when the worker opens the HTTPS listener.
pub(crate) fn wants_https(config: &uniproxy_config::Config) -> bool {
    use uniproxy_config::model::TlsMode;
    config.sites.iter().any(|s| match &s.tls {
        TlsMode::Manual { .. } => true,
        TlsMode::Auto => !s.host.starts_with('*') && publicly_certifiable(&s.host),
        TlsMode::Off => false,
    })
}

pub fn publicly_certifiable(host: &str) -> bool {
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

fn cert_files(storage: &Path, name: &str) -> (PathBuf, PathBuf) {
    let dir = storage.join(name);
    (dir.join("cert.pem"), dir.join("key.pem"))
}

/// Manual certificates plus every ACME certificate already on disk.
fn build_store(
    manual: &[(Vec<u8>, Vec<u8>)],
    auto: &[String],
    storage: &Path,
) -> Result<CertStore, String> {
    let mut store = CertStore::new();
    for (c, k) in manual {
        store
            .add_pem(c, k)
            .map_err(|e| format!("certificate: {e}"))?;
    }
    for name in auto {
        let (cp, kp) = cert_files(storage, name);
        if let (Ok(c), Ok(k)) = (std::fs::read(&cp), std::fs::read(&kp))
            && let Err(e) = store.add_pem(&c, &k)
        {
            // A damaged pair on disk: re-issue instead of refusing to start.
            eprintln!(
                "uniproxy: warning: {}: {e}; it will be issued again",
                cp.display()
            );
        }
    }
    Ok(store)
}

impl Acme {
    /// Issues missing or expiring certificates forever; swaps them in as they arrive.
    /// Runs on one event-loop thread.
    pub async fn run(self) {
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
                            eprintln!(
                                "uniproxy: acme: UNIPROXY_ACME_CA_ROOT {}: {e}",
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
                        eprintln!("uniproxy: acme: account at {}: {e}", self.ca);
                        return false;
                    }
                }
            }
            let c = client.as_mut().expect("client");
            match c.issue(&[name.as_str()]).await {
                Ok(_) => {
                    eprintln!("uniproxy: acme: certificate for {name} issued");
                    changed = true;
                }
                Err(e) => {
                    eprintln!("uniproxy: acme: {name}: {e}");
                    all_ok = false;
                }
            }
        }
        if changed {
            match build_store(&self.manual, &self.names, &self.storage) {
                Ok(store) => self.resolver.replace(store),
                Err(e) => eprintln!("uniproxy: acme: reloading certificates: {e}"),
            }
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
