//! What the listeners need for TLS: certificates from the files that the configuration names or
//! from ACME, and the rules for clients.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use uniproxy_config::Config;
use uniproxy_config::model::{AdminTls, GlobalTls, TcpTls, TlsMode, TlsPolicy};
use uniproxy_http::TlsConfigs;
use uniproxy_rt::note;
use uniproxy_tls::{CertStore, ListenerCerts, ListenerTls, ServedCerts, ServerConfig, TlsParams, server_config_params};

use crate::http3;

mod acme;
mod files;

pub(crate) use acme::Acme;
use acme::publicly_certifiable;
pub(crate) use files::Files;

/// The HTTPS side of the sites.
pub(crate) struct Https {
    pub(crate) tls: TlsConfigs,
    /// For HTTP/3, which asks nobody for a certificate. `None`: there is none.
    pub(crate) http3: Option<Arc<ServerConfig>>,
    /// `None`: no site is `auto`.
    pub(crate) acme: Option<Acme>,
    /// Sites served over HTTPS (certificate files, or ACME-eligible names).
    pub(crate) hosts: Vec<String>,
}

fn params(p: &TlsPolicy) -> TlsParams {
    TlsParams {
        min: p.min_version,
        max: p.max_version,
        cipher_suites: p.cipher_suites.clone(),
        cipher_order: p.cipher_order,
        curves: p.curves.clone(),
        tickets: p.tickets,
    }
}

/// Reads what the sites serve over HTTPS. `None` when no site wants it.
pub(crate) fn https(config: &Config, all: &Arc<ServedCerts>, files: Files<'_>) -> Result<Option<Https>, String> {
    let Some((certs, acme, hosts)) = of_sites(config, all, files)? else { return Ok(None) };
    // `limits.http2.enabled: false` takes `h2` out of ALPN, as HAProxy's tune.h2.fe.enabled does.
    let alpn: &[&[u8]] = if config.limits.http2.enabled { &[b"h2", b"http/1.1"] } else { &[b"http/1.1"] };
    let params = params(&config.tls.policy);
    let open = server_config_params(certs.resolver(), alpn, &params, None).map_err(|e| format!("tls: {e}"))?;
    let mut tls = TlsConfigs::new(open.clone());
    // What a pattern such as `*` asks of its clients is not asked of a site with a name of its own.
    let by_pattern = config.sites.iter().any(|s| s.client_auth.is_some() && s.host.starts_with('*'));
    // Mutual TLS per site: its own config, chosen by SNI after the ClientHello. The files are
    // read here, so a reload (a new worker) reads them again, as it does the certificates.
    for site in &config.sites {
        let Some(c) = &site.client_auth else {
            if by_pattern {
                tls.add(&site.host, open.clone());
            }
            continue;
        };
        let place = format!("site {}", site.host);
        let live = files.client_auth(c, &place)?.live(all, certs.resolver(), alpn, &params).map_err(|e| format!("{place}: client_auth: {e}"))?;
        tls.add_live(&site.host, live);
    }
    let http3 = match config.listen.http3 {
        None => None,
        Some(_) => {
            let tls = server_config_params(certs.resolver(), &[http3::ALPN], &params, None).map_err(|e| format!("listen.http3: tls: {e}"))?;
            http3::check(&config.limits, tls.clone())?;
            Some(tls)
        }
    };
    Ok(Some(Https { tls, http3, acme, hosts }))
}

type OfSites = (ListenerCerts, Option<Acme>, Vec<String>);

/// The certificates of the sites, the ACME work, and who is served over HTTPS.
fn of_sites(config: &Config, all: &Arc<ServedCerts>, files: Files<'_>) -> Result<Option<OfSites>, String> {
    let certs = all.listener();
    fill(&certs, &config.tls, files)?;
    certs.publish();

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
            TlsMode::Auto if set_covers(&certs, &site.host) => hosts.push(site.host.clone()),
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
    for (cert, key, sites) in &manual {
        let pair = files.pair(cert, Some(key), &format!("site {}: tls", sites[0]))?;
        let others = add(&certs, &pair, sites, "tls")?;
        for site in others.iter().filter(|s| *s != "*") {
            note!("warning: site {site}: its certificate {} is for other names, so its HTTPS clients will be refused", pair.name);
        }
    }
    let acme = (!auto.is_empty()).then(|| Acme::new(auto, &config.tls, certs.clone()));
    certs.publish();
    Ok(Some((certs, acme, hosts)))
}

/// Whether the config serves HTTPS (some site has a certificate file or a public ACME name):
/// exactly when the worker opens the HTTPS listener.
pub(crate) fn wants_https(config: &Config, files: Files<'_>) -> bool {
    let certs = Arc::new(ServedCerts::default()).listener();
    // A set that does not read is an error at the start; then the listener is wanted.
    if fill(&certs, &config.tls, files).is_err() {
        return true;
    }
    certs.publish();
    config.sites.iter().any(|s| match &s.tls {
        TlsMode::Manual { .. } => true,
        TlsMode::Auto => set_covers(&certs, &s.host) || (!s.host.starts_with('*') && publicly_certifiable(&s.host)),
        TlsMode::Off => false,
    })
}

/// Whether the certificates of `tls.certs` cover a site's host: `*` takes any of them, a name
/// takes an exact or a one-label wildcard certificate (as a handshake would pick it).
fn set_covers(certs: &ListenerCerts, host: &str) -> bool {
    if host == "*" { certs.serves_any() } else { certs.covers(host) }
}

/// `tls.certs` and `tls.default_cert`. Of two with a certificate for one name, the first one is
/// served.
fn fill(certs: &ListenerCerts, tls: &GlobalTls, files: Files<'_>) -> Result<(), String> {
    for pair in files.set(&tls.certs, "tls.certs")? {
        add(certs, &pair, &[], "tls.certs")?;
    }
    if let Some(entry) = &tls.default_cert {
        const WHAT: &str = "tls.default_cert";
        let pair = files.one(entry, WHAT)?;
        add(certs, &pair, &[], WHAT)?;
        certs.set_default(&pair.name);
    }
    Ok(())
}

/// Returns the `sites` that the certificate does not cover.
fn add(certs: &ListenerCerts, pair: &files::Pair, sites: &[String], what: &str) -> Result<Vec<String>, String> {
    let named = match &pair.key_file {
        Some(key) => format!("{}, ключ {key}", pair.name),
        None => pair.name.clone(),
    };
    certs.add(&pair.name, &pair.cert, &pair.key, sites).map_err(|e| format!("{what}: {named}: {e}"))
}

/// The TLS of a TCP listener. `place`: which one, for the errors.
pub(crate) fn tcp(t: &TcpTls, all: &Arc<ServedCerts>, files: Files<'_>, place: &str) -> Result<ListenerTls, String> {
    let certs = all.listener();
    if let Some(cert) = &t.cert {
        let what = format!("{place}: tls.cert");
        let pair = match &t.key {
            Some(key) => files.pair(cert, Some(key), &what)?,
            None => files.first(cert, &what)?,
        };
        add(&certs, &pair, &[], &what)?;
        certs.set_default(&pair.name);
    }
    let what = format!("{place}: tls.certs");
    for pair in files.set(&t.certs, &what)? {
        add(&certs, &pair, &[], &what)?;
    }
    certs.publish();
    let p = params(&t.policy);
    let alpn: Vec<&[u8]> = t.alpn.iter().map(String::as_bytes).collect();
    match t.client_auth.as_ref().map(|c| files.client_auth(c, place)).transpose()? {
        Some(client) => {
            let live = client.live(all, certs.resolver(), &alpn, &p).map_err(|e| format!("{place}: client_auth: {e}"))?;
            Ok(ListenerTls::Live(live))
        }
        None => {
            let cfg = server_config_params(certs.resolver(), &alpn, &p, None).map_err(|e| format!("{place}: tls: {e}"))?;
            Ok(ListenerTls::Fixed(cfg))
        }
    }
}

/// The TLS of the admin endpoint (`listen.admin: {tls, client_auth}`): the certificate it shows
/// to everyone, and the client certificates it asks for.
pub(crate) fn admin(admin: &AdminTls, all: &Arc<ServedCerts>, policy: &TlsPolicy, files: Files<'_>) -> Result<ListenerTls, String> {
    const PLACE: &str = "listen.admin";
    let pair = files.pair(&admin.cert, Some(&admin.key), "listen.admin: tls")?;
    let store = CertStore::from_pem(&pair.cert, &pair.key).map_err(|e| format!("listen.admin: tls: {}: {e}", pair.name))?;
    let p = params(policy);
    let resolver = Arc::new(store);
    match admin.client_auth.as_ref().map(|c| files.client_auth(c, PLACE)).transpose()? {
        Some(client) => {
            let live = client.live(all, resolver, &[], &p).map_err(|e| format!("{PLACE}: client_auth: {e}"))?;
            Ok(ListenerTls::Live(live))
        }
        None => {
            let cfg = server_config_params(resolver, &[], &p, None).map_err(|e| format!("{PLACE}: {e}"))?;
            Ok(ListenerTls::Fixed(cfg))
        }
    }
}
