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
mod crt_lists;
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
    /// The crt-list lines of the listener, for the checks of the requests.
    pub(crate) crt: Option<Arc<uniproxy_tls::CrtShared>>,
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

/// The ALPN of the HTTPS listener: `h2` unless `limits.http2.enabled` is off.
fn listener_alpn(config: &Config) -> Vec<String> {
    let protocols: &[&str] = if config.limits.http2.enabled { &["h2", "http/1.1"] } else { &["http/1.1"] };
    protocols.iter().map(|p| (*p).to_owned()).collect()
}

/// Reads what the sites serve over HTTPS. `None` when no site wants it.
pub(crate) fn https(config: &Config, all: &Arc<ServedCerts>, files: Files<'_>) -> Result<Option<Https>, String> {
    let Some((certs, acme, hosts, crt)) = of_sites(config, all, files)? else { return Ok(None) };
    // `limits.http2.enabled: false` takes `h2` out of ALPN, as HAProxy's tune.h2.fe.enabled does.
    let alpn: &[&[u8]] = if config.limits.http2.enabled { &[b"h2", b"http/1.1"] } else { &[b"http/1.1"] };
    let params = params(&config.tls.policy);
    // With crt-list lines, the listener's own configuration resolves its lines first, then the store.
    let open = match &crt {
        Some(l) => server_config_params(crt_lists::own_resolver(&l.shared), alpn, &params, None),
        None => server_config_params(certs.resolver(), alpn, &params, None),
    }
    .map_err(|e| format!("tls: {e}"))?;
    let mut tls = TlsConfigs::new(open.clone());
    if let Some(l) = &crt {
        tls = tls.with_crt(l.router.clone());
    }
    // A site's own configuration resolves its certificates as the listener's: its lines and the store,
    // and under strict-sni no default certificate.
    let site_resolver: Arc<dyn uniproxy_tls::ResolvesServerCert> = match &crt {
        Some(l) => crt_lists::own_resolver(&l.shared),
        None => certs.resolver(),
    };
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
        let live = files.client_auth(c, &place)?.live(all, site_resolver.clone(), alpn, &params).map_err(|e| format!("{place}: client_auth: {e}"))?;
        tls.add_live(&site.host, live);
    }
    let http3 = match config.listen.http3 {
        None => None,
        Some(_) => {
            // HTTP/3 asks no one for a certificate and has no configuration per name: a line with
            // options is refused by `crt_lists::load`, so the lines here are the listener's own.
            let resolver: Arc<dyn uniproxy_tls::ResolvesServerCert> = match &crt {
                Some(l) => crt_lists::own_resolver(&l.shared),
                None => certs.resolver(),
            };
            let tls = server_config_params(resolver, &[http3::ALPN], &params, None).map_err(|e| format!("listen.http3: tls: {e}"))?;
            http3::check(&config.limits, tls.clone())?;
            Some(tls)
        }
    };
    Ok(Some(Https { tls, http3, acme, hosts, crt: crt.map(|l| l.shared) }))
}

type OfSites = (ListenerCerts, Option<Acme>, Vec<String>, Option<crt_lists::Loaded>);

/// The certificates of the sites, the ACME work, and who is served over HTTPS.
fn of_sites(config: &Config, all: &Arc<ServedCerts>, files: Files<'_>) -> Result<Option<OfSites>, String> {
    let certs = all.listener();
    fill(&certs, &config.tls, files)?;
    certs.publish();
    let alpn = listener_alpn(config);
    let inherit = crt_lists::Inherit { alpn: alpn.clone(), policy: config.tls.policy.clone(), client: None, place: "tls".into() };
    let client_sites: Vec<String> = config.sites.iter().filter(|s| s.client_auth.is_some()).map(|s| s.host.clone()).collect();
    let crt = crt_lists::load(
        all,
        &crt_lists::Listener {
            place: "https",
            paths: &config.tls.crt_lists,
            files,
            store: certs.resolver(),
            inherit: &inherit,
            http3: config.listen.http3.is_some(),
            strict: config.tls.strict_sni,
            client_sites: &client_sites,
        },
    )?;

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
            TlsMode::Auto if set_covers(&certs, &site.host) || crt_covers(crt.as_ref(), &site.host) => {
                hosts.push(site.host.clone())
            }
            // Nothing would answer for it: HTTP is what it falls back to, and what ACME asks over.
            TlsMode::Auto if config.listen.http.is_none() => {
                return Err(format!(
                    "site {}: no certificate of tls.certs or tls.crt_lists is for this name, and listen.http is off, so \
                     none can be issued: give it tls: {{ cert, key }}, or turn listen.http on",
                    site.host
                ));
            }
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
    Ok(Some((certs, acme, hosts, crt)))
}

/// Whether the config serves HTTPS (some site has a certificate file or a public ACME name):
/// exactly when the worker opens the HTTPS listener (crt-list lines count for every site that is not off).
pub(crate) fn wants_https(config: &Config, files: Files<'_>) -> bool {
    // The lines of crt-list can name any site: the listener is wanted for every site that is not off.
    if !config.tls.crt_lists.is_empty() && config.sites.iter().any(|s| !matches!(s.tls, TlsMode::Off)) {
        return true;
    }
    let certs = Arc::new(ServedCerts::default()).listener();
    // A set that does not read is an error at the start; then the listener is wanted.
    if fill(&certs, &config.tls, files).is_err() {
        return true;
    }
    certs.publish();
    config.sites.iter().any(|s| match &s.tls {
        TlsMode::Manual { .. } => true,
        TlsMode::Auto => {
            set_covers(&certs, &s.host)
                || (!s.host.starts_with('*') && publicly_certifiable(&s.host))
                || (s.host == "*" && !config.tls.crt_lists.is_empty())
        }
        TlsMode::Off => false,
    })
}

/// Whether the crt-list lines serve a site's host: `*` takes any line, a name takes a line that names it.
fn crt_covers(crt: Option<&crt_lists::Loaded>, host: &str) -> bool {
    crt.is_some_and(|l| if host == "*" { !l.shared.is_empty() } else { l.shared.current().names(host) })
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

/// The TLS of a TCP listener: its certificates, its crt-list lines (`crt_lists`, with the router of
/// their groups), and the client certificates it asks for. `place`: which listener, for the errors.
pub(crate) fn tcp(
    t: &TcpTls,
    all: &Arc<ServedCerts>,
    files: Files<'_>,
    place: &str,
) -> Result<(ListenerTls, Option<Arc<uniproxy_tls::CrtRouter>>), String> {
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
    let client = t.client_auth.as_ref().map(|c| files.client_auth(c, place)).transpose()?;
    let inherit = crt_lists::Inherit { alpn: t.alpn.clone(), policy: t.policy.clone(), client: t.client_auth.clone(), place: place.into() };
    let crt = crt_lists::load(
        all,
        &crt_lists::Listener {
            place,
            paths: &t.crt_lists,
            files,
            store: certs.resolver(),
            inherit: &inherit,
            http3: false,
            strict: t.strict_sni,
            client_sites: &[],
        },
    )?;
    let resolver: Arc<dyn uniproxy_tls::ResolvesServerCert> = match &crt {
        Some(l) => crt_lists::own_resolver(&l.shared),
        None => certs.resolver(),
    };
    let router = crt.map(|l| l.router);
    let listen = match client {
        Some(client) => {
            let live = client.live(all, resolver, &alpn, &p).map_err(|e| format!("{place}: client_auth: {e}"))?;
            ListenerTls::Live(live)
        }
        None => ListenerTls::Fixed(server_config_params(resolver, &alpn, &p, None).map_err(|e| format!("{place}: tls: {e}"))?),
    };
    Ok((listen, router))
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
