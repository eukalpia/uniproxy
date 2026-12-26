//! What the listeners need for TLS: certificates from the files that the configuration names or
//! from ACME, and the rules for clients.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use uniproxy_config::Config;
use uniproxy_config::model::{AcmeScheduler, AdminTls, GlobalTls, TcpTls, TlsMode, TlsPolicy};
use uniproxy_http::TlsConfigs;
use uniproxy_rt::note;
use uniproxy_tls::{CertStore, ListenerCerts, ListenerTls, ServedCerts, ServerConfig, TicketKeys, TlsParams, server_config_params, sigalg_schemes};

use crate::http3;

mod acme;
mod crt_lists;
mod dns_txt;
mod eab;
mod files;
mod internal;

pub(crate) use acme::{Acme, AcmeRuntime};
use acme::publicly_certifiable;
pub(crate) use files::Files;
pub(crate) use internal::{Internal, root_of};

/// The HTTPS side of the sites.
pub(crate) struct Https {
    pub(crate) tls: TlsConfigs,
    /// For HTTP/3, which asks nobody for a certificate. `None`: there is none.
    pub(crate) http3: Option<Arc<ServerConfig>>,
    /// `None`: no site is `auto`.
    pub(crate) acme: Option<Acme>,
    /// `None`: no site is `internal`.
    pub(crate) internal: Option<Internal>,
    /// Sites served over HTTPS (certificate files, our own certificates, or ACME-eligible names).
    pub(crate) hosts: Vec<String>,
    /// The crt-list lines of the listener, for the checks of the requests.
    pub(crate) crt: Option<Arc<uniproxy_tls::CrtShared>>,
}

/// `place`: whose policy it is, for the errors.
fn params(p: &TlsPolicy, files: Files<'_>, place: &str) -> Result<TlsParams, String> {
    let ticket_keys = |path: &std::path::PathBuf| {
        let text = files.read(path, &format!("{place}.ticket_keys"))?;
        TicketKeys::parse(&String::from_utf8_lossy(&text)).map(Arc::new).map_err(|e| format!("{place}.ticket_keys: {}: {e}", path.display()))
    };
    let sigalgs = |names: &[String]| sigalg_schemes(names).map_err(|e| format!("{place}: {e}"));
    Ok(TlsParams {
        ticket_keys: p.ticket_keys.as_ref().map(ticket_keys).transpose()?,
        session_lifetime: p.session_lifetime,
        session_cache: p.session_cache as usize,
        cert_compression: p.certificate_compression,
        max_record: p.max_record,
        min: p.min_version,
        max: p.max_version,
        cipher_suites: p.cipher_suites.clone(),
        cipher_order: p.cipher_order,
        curves: p.curves.clone(),
        tickets: p.tickets,
        sigalgs: sigalgs(&p.sigalgs)?,
        client_sigalgs: sigalgs(&p.client_sigalgs)?,
    })
}

/// The ALPN of the HTTPS listener: `h2` unless `limits.http2.enabled` is off.
fn listener_alpn(config: &Config) -> Vec<String> {
    https_alpn(config).iter().map(|p| (*p).to_owned()).collect()
}

/// The ALPN protocols of the HTTPS listener: `proto h1` leaves out `h2`, `proto h2` leaves out
/// `http/1.1`, and `limits.http2.enabled: false` leaves out `h2` (as HAProxy's tune.h2.fe.enabled).
fn https_alpn(config: &Config) -> &'static [&'static str] {
    use uniproxy_config::model::HttpProto;
    match (config.limits.http2.enabled, config.listen.https_opts.proto) {
        (false, _) | (true, Some(HttpProto::H1)) => &["http/1.1"],
        (true, Some(HttpProto::H2)) => &["h2"],
        (true, None) => &["h2", "http/1.1"],
    }
}

/// Reads what the sites serve over HTTPS. `None` when no site wants it.
pub(crate) fn https(config: &Config, all: &Arc<ServedCerts>, files: Files<'_>) -> Result<Option<Https>, String> {
    let params = params(&config.tls.policy, files, "tls")?;
    let Some((certs, acme, internal, hosts, crt)) = of_sites(config, &params, all, files)? else { return Ok(None) };
    // `limits.http2.enabled: false` takes `h2` out of ALPN, as HAProxy's tune.h2.fe.enabled does.
    let alpn: Vec<&[u8]> = https_alpn(config).iter().map(|p| p.as_bytes()).collect();
    let alpn = alpn.as_slice();
    certs.resolver().check_sigalgs(&params.sigalgs).map_err(|e| format!("tls.sigalgs: {e}"))?;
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
    let site_resolver: Arc<dyn uniproxy_tls::Certs> = match &crt {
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
            let resolver: Arc<dyn uniproxy_tls::Certs> = match &crt {
                Some(l) => crt_lists::own_resolver(&l.shared),
                None => certs.resolver(),
            };
            let tls = server_config_params(resolver, &[http3::ALPN], &params, None).map_err(|e| format!("listen.http3: tls: {e}"))?;
            http3::check(&config.limits, tls.clone())?;
            Some(tls)
        }
    };
    Ok(Some(Https { tls, http3, acme, internal, hosts, crt: crt.map(|l| l.shared) }))
}

type OfSites = (ListenerCerts, Option<Acme>, Option<Internal>, Vec<String>, Option<crt_lists::Loaded>);

/// The certificates of the sites, the ACME work, and who is served over HTTPS.
fn of_sites(config: &Config, params: &TlsParams, all: &Arc<ServedCerts>, files: Files<'_>) -> Result<Option<OfSites>, String> {
    let certs = all.listener();
    fill(&certs, &config.tls, files)?;
    certs.publish();
    let alpn = listener_alpn(config);
    let inherit = crt_lists::Inherit { alpn: alpn.clone(), params: params.clone(), client: None, place: "tls".into() };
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
    let mut auto: Vec<(String, String)> = Vec::new();
    let mut own = Vec::new();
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
            TlsMode::Auto { .. } if set_covers(&certs, &site.host) || crt_covers(crt.as_ref(), &site.host) => {
                hosts.push(site.host.clone())
            }
            // Nothing would answer for it: HTTP is what it falls back to, and what ACME asks over.
            TlsMode::Auto { .. } if config.listen.http.is_none() => {
                return Err(format!(
                    "site {}: no certificate of tls.certs or tls.crt_lists is for this name, and listen.http is off, so \
                     none can be issued: give it tls: {{ cert, key }}, or turn listen.http on",
                    site.host
                ));
            }
            TlsMode::Auto { .. } if site.host == "*" => note!(
                "note: site \"*\": there is no name to get a certificate for; serving HTTP only \
                 (set tls: {{ cert, key }} for HTTPS)"
            ),
            TlsMode::Auto { section } if site.host.starts_with("*.") && !acme::proves_wildcards(config, section) => note!(
                "warning: site {}: only acme_challenge: dns-01 gets a certificate for a wildcard; \
                 set it, or give the site tls: {{ cert, key }} or tls: off",
                site.host
            ),
            TlsMode::Auto { .. } if !publicly_certifiable(&site.host) => note!(
                "note: site {}: no public certificate possible for this name; serving HTTP only \
                 (set tls: {{ cert, key }} for HTTPS)",
                site.host
            ),
            TlsMode::Auto { section } => {
                hosts.push(site.host.clone());
                auto.push((section.clone(), site.host.clone()));
            }
            TlsMode::Internal => {
                hosts.push(site.host.clone());
                own.push(site.host.clone());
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
    let plans = acme::plans(config, &auto, files);
    let scheduler = config.tls.acme_scheduler == AcmeScheduler::Auto;
    let dns = config.dns.main.servers.clone().unwrap_or_default();
    let acme = (!plans.is_empty()).then(|| Acme::new(plans, certs.clone(), scheduler, dns));
    let internal = (!own.is_empty()).then(|| Internal::new(config, own, certs.clone(), files));
    certs.publish();
    Ok(Some((certs, acme, internal, hosts, crt)))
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
        TlsMode::Manual { .. } | TlsMode::Internal => true,
        TlsMode::Auto { section } => {
            set_covers(&certs, &s.host)
                || (publicly_certifiable(&s.host) && (!s.host.starts_with('*') || acme::proves_wildcards(config, section)))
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
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let add = |response| {
        let staple = uniproxy_tls::Staple { response, issuer: pair.issuer.as_deref(), update: pair.ocsp_update };
        certs.add_with(&pair.name, &pair.cert, &pair.key, sites, staple, now)
    };
    // A response gets old by itself: that must not keep the proxy from starting.
    let added = match add(pair.ocsp.as_deref()) {
        Err(e @ uniproxy_tls::Error::Ocsp(_)) => {
            note!("{}.ocsp: {e}: the certificate is served without it", pair.name);
            add(None)
        }
        added => added,
    };
    added.map_err(|e| format!("{what}: {named}: {e}"))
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
    let what = format!("{place}: tls");
    let p = params(&t.policy, files, &what)?;
    certs.resolver().check_sigalgs(&p.sigalgs).map_err(|e| format!("{what}.sigalgs: {e}"))?;
    let alpn: Vec<&[u8]> = t.alpn.iter().map(String::as_bytes).collect();
    let client = t.client_auth.as_ref().map(|c| files.client_auth(c, place)).transpose()?;
    let inherit = crt_lists::Inherit { alpn: t.alpn.clone(), params: p.clone(), client: t.client_auth.clone(), place: place.into() };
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
    let resolver: Arc<dyn uniproxy_tls::Certs> = match &crt {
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
    let p = params(policy, files, "tls")?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_of_ticket_keys_is_beside_the_configuration() {
        let dir = std::env::temp_dir().join(format!("uniproxy-ticket-keys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let read = |text: &str| {
            std::fs::write(dir.join("keys"), text).unwrap();
            let policy = TlsPolicy { ticket_keys: Some("keys".into()), ..TlsPolicy::default() };
            params(&policy, Files::of(Some(&dir)), "tls").map(|p| p.ticket_keys.is_some())
        };
        let key = |first: &str| format!("{first}{}\n", "A".repeat(63)); // 48 bytes
        assert_eq!(read(&[key("A"), key("B"), key("C")].concat()), Ok(true));
        let e = read(&key("A")).unwrap_err();
        assert!(e.starts_with("tls.ticket_keys: keys: "), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
        let policy = TlsPolicy { ticket_keys: Some("keys".into()), ..TlsPolicy::default() };
        assert!(params(&policy, Files::of(Some(&dir)), "tls").is_err());
    }
}
