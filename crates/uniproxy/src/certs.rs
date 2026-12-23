//! Certificates for the HTTPS listener: files from the config, and ACME for `tls: auto`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use uniproxy_acme::{AcmeClient, AcmeConfig, ChallengeStore, RootsChoice, needs_renewal};
use uniproxy_config::Config;
use uniproxy_config::model::{AdminTls, TlsMode};
use uniproxy_rt as rt;
use uniproxy_tls::{CertStore, ClientAuthPem, ReloadableCerts, ServedCerts, ServerConfig, TlsParams, server_config_params};
use uniproxy_rt::note;

const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
const RECHECK: Duration = Duration::from_secs(12 * 3600);
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(10 * 60);

/// What the HTTPS side needs: the swappable store, plus ACME work if any site is `auto`.
pub struct Certs {
    pub resolver: Arc<ReloadableCerts>,
    /// The same store as the files it was built from: the admin endpoint changes it.
    pub served: Arc<ServedCerts>,
    pub acme: Option<Acme>,
    /// Sites served over HTTPS (certificate files, or ACME-eligible names).
    pub hosts: Vec<String>,
}

pub struct Acme {
    pub challenges: ChallengeStore,
    names: Vec<String>,
    storage: PathBuf,
    ca: String,
    email: Option<String>,
    served: Arc<ServedCerts>,
}

fn default_storage() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(h) => Path::new(&h).join(".local/share/uniproxy"),
        None => PathBuf::from("/var/lib/uniproxy"),
    }
}

/// Collects certificates. `None` when no site wants HTTPS.
pub fn load(config: &Config) -> Result<Option<Certs>, String> {
    let resolver = Arc::new(ReloadableCerts::new(CertStore::new()));
    let served = Arc::new(ServedCerts::new(resolver.clone()));
    fill_pool(&served, &config.tls.certs)?;
    served.publish();

    // Many sites may name one file: it is read once.
    let mut manual: Vec<(&Path, &Path, Vec<String>)> = Vec::new();
    let mut seen: HashMap<(&Path, &Path), usize> = HashMap::new();
    let mut auto = Vec::new();
    let mut hosts = Vec::new();
    for site in &config.sites {
        match &site.tls {
            TlsMode::Manual { cert, key } => {
                hosts.push(site.host.clone());
                let at = *seen.entry((cert, key)).or_insert(manual.len());
                if at == manual.len() {
                    manual.push((cert, key, Vec::new()));
                }
                manual[at].2.push(site.host.clone());
            }
            TlsMode::Auto if pool_covers(&served, &site.host) => hosts.push(site.host.clone()),
            TlsMode::Auto if site.host == "*" => note!(
                "note: site \"*\": there is no name to get a certificate for; serving HTTP only \
                 (set tls: {{ cert, key }} for HTTPS)"
            ),
            TlsMode::Auto if site.host.starts_with("*.") => note!(
                "warning: site {}: wildcard certificates need DNS-01, which is not supported yet; \
                 give it tls: {{ cert, key }} or tls: off",
                site.host
            ),
            TlsMode::Auto if !publicly_certifiable(&site.host) => note!(
                "note: site {}: no public certificate possible for this name; serving HTTP only \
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
    if hosts.is_empty() {
        return Ok(None);
    }
    let storage = config.tls.storage.clone().unwrap_or_else(default_storage);
    for (cert, key, sites) in &manual {
        let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
        let name = cert.display().to_string();
        let others = served.add_served(&name, &read(cert)?, &read(key)?, sites).map_err(|e| format!("{name}: {e}"))?;
        for site in others.iter().filter(|s| *s != "*") {
            note!("warning: site {site}: its certificate {name} is for other names, so its HTTPS clients will be refused");
        }
    }
    serve_auto(&served, &auto, &storage);
    served.publish();
    let acme = (!auto.is_empty()).then(|| Acme {
        challenges: ChallengeStore::new(),
        names: auto,
        storage,
        ca: config
            .tls
            .acme_ca
            .clone()
            .unwrap_or_else(|| LETS_ENCRYPT.to_string()),
        email: config.tls.acme_email.clone(),
        served: served.clone(),
    });
    Ok(Some(Certs {
        resolver,
        served,
        acme,
        hosts,
    }))
}

/// Whether the config serves HTTPS (some site has a certificate file or a public ACME name):
/// exactly when the worker opens the HTTPS listener.
pub(crate) fn wants_https(config: &uniproxy_config::Config) -> bool {
    use uniproxy_config::model::TlsMode;
    // A pool that does not read is an error at the start; then the listener is wanted.
    let pool = ServedCerts::empty();
    if fill_pool(&pool, &config.tls.certs).is_err() {
        return true;
    }
    pool.publish();
    config.sites.iter().any(|s| match &s.tls {
        TlsMode::Manual { .. } => true,
        TlsMode::Auto => pool_covers(&pool, &s.host) || (!s.host.starts_with('*') && publicly_certifiable(&s.host)),
        TlsMode::Off => false,
    })
}

/// Whether the certificates of `tls.certs` cover a site's host: `*` takes any of them, a name
/// takes an exact or a one-label wildcard certificate (as a handshake would pick it).
fn pool_covers(served: &ServedCerts, host: &str) -> bool {
    if host == "*" { served.serves_any() } else { served.covers(host) }
}

/// One file of `tls.certs`: the name it is served under (its path), its PEM and its key.
struct PoolFile {
    name: String,
    cert: Vec<u8>,
    key: Vec<u8>,
}

/// Serves every certificate of `paths` in order: a file, or the files of a directory in name
/// order. Of two with a certificate for one name, the first one is served. Files that HAProxy
/// skips in a directory are skipped too: dot files, `.key`, `.issuer`, `.ocsp` and `.sctl`.
/// Nothing is served on an error; the caller stops the start.
fn fill_pool(served: &ServedCerts, paths: &[PathBuf]) -> Result<(), String> {
    for file in read_pool(paths)? {
        served.add_served(&file.name, &file.cert, &file.key, &[]).map_err(|e| format!("tls.certs: {}: {e}", file.name))?;
    }
    Ok(())
}

fn read_pool(paths: &[PathBuf]) -> Result<Vec<PoolFile>, String> {
    let mut out = Vec::new();
    for path in paths {
        if !path.is_dir() {
            out.push(read_pool_file(path)?);
            continue;
        }
        let entries = std::fs::read_dir(path).map_err(|e| format!("tls.certs: {}: {e}", path.display()))?;
        let mut files: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let p = entry.map_err(|e| format!("tls.certs: {}: {e}", path.display()))?.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let reserved = name.rsplit_once('.').is_some_and(|(_, ext)| matches!(ext, "key" | "issuer" | "ocsp" | "sctl"));
            if !name.starts_with('.') && !reserved && p.is_file() {
                files.push(p);
            }
        }
        if files.is_empty() {
            return Err(format!("tls.certs: в каталоге {} нет сертификатов", path.display()));
        }
        files.sort();
        for p in &files {
            out.push(read_pool_file(p)?);
        }
    }
    Ok(out)
}

/// A file with the certificate chain and the key, or with the chain and `<file>.key`.
fn read_pool_file(path: &Path) -> Result<PoolFile, String> {
    let cert = std::fs::read(path).map_err(|e| format!("tls.certs: {}: {e}", path.display()))?;
    let key = if uniproxy_tls::pem_has_key(&cert) {
        cert.clone()
    } else {
        let key_path = PathBuf::from(format!("{}.key", path.display()));
        std::fs::read(&key_path).map_err(|e| format!("tls.certs: {}: нет ключа в файле, и {} не читается: {e}", path.display(), key_path.display()))?
    };
    Ok(PoolFile { name: path.display().to_string(), cert, key })
}

/// Can a public CA issue a certificate for `host`? Like Caddy: not for IP literals,
/// single-label names, `localhost`, or reserved/special-use zones (RFC 2606, 6761, 8375).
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

/// Takes the ACME certificates already on disk. A damaged pair is issued again by the next
/// round.
fn serve_auto(served: &ServedCerts, auto: &[String], storage: &Path) {
    for name in auto {
        let (cp, kp) = cert_files(storage, name);
        if let (Ok(c), Ok(k)) = (std::fs::read(&cp), std::fs::read(&kp))
            && let Err(e) = served.add_served(&cp.display().to_string(), &c, &k, std::slice::from_ref(name))
        {
            note!("warning: {}: {e}; it will be issued again", cp.display());
        }
    }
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
            serve_auto(&self.served, &self.names, &self.storage);
            self.served.publish();
        }
        all_ok
    }
}

/// The TLS configuration of the admin endpoint (`listen.admin: {tls, client_auth}`): the
/// certificate it shows, and the client certificates it asks for. Loaded like the certificates
/// of sites: a file that does not read, or a key that does not fit, stops the start.
pub fn admin_tls(admin: &AdminTls, params: &TlsParams) -> Result<Arc<ServerConfig>, String> {
    let read = |p: &Path, what: &str| std::fs::read(p).map_err(|e| format!("listen.admin {what} {}: {e}", p.display()));
    let cert = read(&admin.cert, "tls.cert")?;
    let key = read(&admin.key, "tls.key")?;
    let store = CertStore::from_pem(&cert, &key).map_err(|e| format!("listen.admin tls: {e}"))?;
    let auth = match &admin.client_auth {
        Some(c) => {
            let ca = read(&c.ca, "client_auth.ca")?;
            let crl = match &c.crl {
                Some(p) => Some(read(p, "client_auth.crl")?),
                None => None,
            };
            Some((ca, crl, c.required))
        }
        None => None,
    };
    let client = auth.as_ref().map(|(ca, crl, required)| ClientAuthPem {
        ca_pem: ca,
        required: *required,
        crl_pem: crl.as_deref(),
    });
    server_config_params(Arc::new(store), &[], params, client).map_err(|e| format!("listen.admin: {e}"))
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
