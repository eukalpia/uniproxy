//! What the listeners need for TLS: certificates from the files that the configuration names or
//! from ACME, and the rules for clients.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use uniproxy_config::Config;
use uniproxy_config::model::{AcmeScheduler, AdminTls, GlobalTls, HttpProto, ListenOptions, Site, TcpTls, TlsMode, TlsPolicy};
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
mod more;
mod on_demand;
mod providers;
mod renewals;

pub(crate) use acme::Acme;
use acme::{Auto, publicly_certifiable};
pub(crate) use files::Files;
pub(crate) use internal::{Internal, root_of};

/// The TLS of the sites.
pub(crate) struct Https {
    /// Of `listen.https`. `None`: no site wants it.
    pub(crate) main: Option<Main>,
    /// Of each of `listen.more`. `None`: it is for plain HTTP.
    pub(crate) more: Vec<Option<TlsConfigs>>,
    /// `None`: no site is `auto`.
    pub(crate) acme: Option<Acme>,
    /// `None`: no site is `internal`.
    pub(crate) internal: Option<Internal>,
}

/// The certificates that are not there yet.
#[derive(Default)]
struct Wanted {
    /// Those that an authority has to issue.
    auto: Vec<Auto>,
    /// Those of `tls: internal`: the host, and where its site is (as [`Auto::on`]).
    own: Vec<(String, usize)>,
}

/// The certificates that a listener gets while its clients wait. `None`: none.
type Gate = Option<Arc<on_demand::Gate>>;

/// What a listener shows: its certificates, those on demand first.
fn with_gate(gate: &Gate, base: Arc<dyn uniproxy_tls::Certs>) -> Arc<dyn uniproxy_tls::Certs> {
    match gate {
        Some(gate) => on_demand::Resolver::over(gate.clone(), base),
        None => base,
    }
}

/// The TLS of the main addresses.
pub(crate) struct Main {
    pub(crate) tls: TlsConfigs,
    /// For HTTP/3, which asks nobody for a certificate. `None`: there is none.
    pub(crate) http3: Option<Arc<ServerConfig>>,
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
        early_data: false, // each listener says it for itself
        tickets_at: None,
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

/// The ALPN protocols of a listener with these options: those of `alpn`, `h1` as `proto` leaves out `h2`, `h2`
/// leaves out `http/1.1`, and `limits.http2.enabled: false` leaves out `h2` (as HAProxy's tune.h2.fe.enabled).
fn alpn(config: &Config, opts: &ListenOptions) -> Vec<String> {
    let named = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    let mut all: Vec<String> = match (opts.proto, &opts.alpn) {
        (Some(HttpProto::H1), _) => named(&["http/1.1"]),
        (Some(HttpProto::H2), _) => named(&["h2"]),
        (None, Some(names)) => names.clone(),
        (None, None) => named(&["h2", "http/1.1"]),
    };
    if !config.limits.http2.enabled && all.iter().any(|name| name == "h2") {
        all.retain(|name| name != "h2");
        if all.is_empty() {
            all = named(&["http/1.1"]);
        }
    }
    all
}

/// The sites on the main addresses.
fn main_sites(config: &Config) -> impl Iterator<Item = &Site> + Clone {
    config.sites.iter().filter(|s| s.listener.is_none())
}

/// Reads what the sites serve over HTTPS.
pub(crate) fn https(config: &Config, all: &Arc<ServedCerts>, files: Files<'_>) -> Result<Https, String> {
    let params = params(&config.tls.policy, files, "tls")?;
    let mut wanted = Wanted::default();
    let main = of_sites(config, &params, all, files, &mut wanted)?;
    let mut more = Vec::with_capacity(config.listen.more.len());
    for (i, l) in config.listen.more.iter().enumerate() {
        more.push(l.tls.then(|| more::certs(config, l, i + 1, all, files, &mut wanted)).transpose()?);
    }
    let shelves: Vec<Option<&ListenerCerts>> = std::iter::once(main.as_ref().map(|m| &m.certs)).chain(more.iter().map(Option::as_ref)).collect();
    let plans = acme::plans(config, &wanted.auto, &shelves, files);
    let (shared, heard) = on_demand::shared(config).unzip();
    let scheduler = config.tls.acme_scheduler == AcmeScheduler::Auto;
    let dns = config.dns.main.servers.clone().unwrap_or_default();
    let engine = shared.as_ref().zip(heard).map(|(shared, heard)| on_demand::engine::Engine { shared: shared.clone(), heard, plans: acme::plans_on_demand(config, shared, files) });
    let providers = providers::all(config, files)?;
    let acme = (!plans.is_empty() || engine.is_some()).then(|| Acme::new(plans, all.clone(), scheduler, dns, providers, engine));
    let shared = shared.as_ref();
    let internal = (!wanted.own.is_empty()).then(|| Internal::new(config, &wanted.own, &shelves, all.clone(), files));
    all.publish();
    let of_more = config.listen.more.iter().zip(&more).map(|(l, certs)| certs.as_ref().map(|certs| more::tls(config, l, certs, shared, &params, all, files)).transpose());
    Ok(Https { more: of_more.collect::<Result<_, _>>()?, main: main.map(|m| main_tls(config, m, shared, &params, all, files)).transpose()?, acme, internal })
}

/// The configurations of `listen.https` and `listen.http3`.
fn main_tls(config: &Config, m: OfSites, shared: Option<&Arc<on_demand::Shared>>, params: &TlsParams, all: &Arc<ServedCerts>, files: Files<'_>) -> Result<Main, String> {
    let OfSites { certs, hosts, crt } = m;
    let gate = shared.and_then(|s| on_demand::Gate::of(s, main_sites(config), &certs, crt.as_ref().map(|l| l.shared.clone())));
    // With crt-list lines, the listener's own configuration resolves its lines first, then the store. So do
    // those of the sites, and under strict-sni there is no default certificate.
    let resolver = || -> Arc<dyn uniproxy_tls::Certs> {
        let named: Arc<dyn uniproxy_tls::Certs> = match &crt {
            Some(l) => crt_lists::own_resolver(&l.shared),
            None => certs.resolver(),
        };
        with_gate(&gate, named)
    };
    let of = |early_data| TlsParams { early_data, ..params.clone() };
    let mut tls = configs(main_sites(config), &certs, resolver(), &alpn(config, &config.listen.https_opts), &of(config.listen.https_opts.early_data), all, files)?;
    if let Some(l) = &crt {
        tls = tls.with_crt(l.router.clone());
    }
    if let Some(gate) = &gate {
        tls = tls.with_gate(gate.clone());
    }
    let http3 = match &config.listen.http3 {
        None => None,
        Some(l) => {
            // HTTP/3 asks no one for a certificate and has no configuration per name: a line with
            // options is refused by `crt_lists::load`, so the lines here are the listener's own.
            let tls = server_config_params(resolver(), &[http3::ALPN], &of(l.early_data), None).map_err(|e| format!("listen.http3: tls: {e}"))?;
            http3::check(&config.limits, tls.clone())?;
            Some(tls)
        }
    };
    Ok(Main { tls, http3, hosts, crt: crt.map(|l| l.shared) })
}

/// The configurations of a listener for `sites`: its own, and one for each site that asks its clients for
/// a certificate. `resolver`: what they show, out of `certs`.
fn configs<'a>(
    sites: impl Iterator<Item = &'a Site> + Clone,
    certs: &ListenerCerts,
    resolver: Arc<dyn uniproxy_tls::Certs>,
    alpn: &[String],
    params: &TlsParams,
    all: &Arc<ServedCerts>,
    files: Files<'_>,
) -> Result<TlsConfigs, String> {
    let alpn: Vec<&[u8]> = alpn.iter().map(|p| p.as_bytes()).collect();
    let alpn = alpn.as_slice();
    certs.resolver().check_sigalgs(&params.sigalgs).map_err(|e| format!("tls.sigalgs: {e}"))?;
    let open = server_config_params(resolver.clone(), alpn, params, None).map_err(|e| format!("tls: {e}"))?;
    let mut tls = TlsConfigs::new(open.clone());
    // What a pattern such as `*` asks of its clients is not asked of a site with a name of its own.
    let by_pattern = sites.clone().any(|s| s.client_auth.is_some() && s.host.starts_with('*'));
    // Mutual TLS per site: its own config, chosen by SNI after the ClientHello. The files are
    // read here, so a reload (a new worker) reads them again, as it does the certificates.
    for site in sites {
        let Some(c) = &site.client_auth else {
            if by_pattern {
                tls.add(&site.host, open.clone());
            }
            continue;
        };
        let place = format!("site {}", site.key());
        let live = files.client_auth(c, &place)?.live(all, resolver.clone(), alpn, params).map_err(|e| format!("{place}: client_auth: {e}"))?;
        tls.add_live(&site.host, live);
    }
    Ok(tls)
}

/// The certificates of `listen.https`, and who is served there.
struct OfSites {
    certs: ListenerCerts,
    hosts: Vec<String>,
    crt: Option<crt_lists::Loaded>,
}

/// The certificates of the sites on the main addresses. Those that are still to be made go to `wanted`.
fn of_sites(config: &Config, params: &TlsParams, all: &Arc<ServedCerts>, files: Files<'_>, wanted: &mut Wanted) -> Result<Option<OfSites>, String> {
    let certs = all.listener();
    fill(&certs, &config.tls, files)?;
    certs.publish();
    let crt = crt_lines(config, params, all, files, &certs)?;
    let mut hosts = Vec::new();
    for site in main_sites(config) {
        let host = || site.host.clone();
        match answer(config, site, |host| set_covers(&certs, host) || crt_covers(crt.as_ref(), host))? {
            Answer::Https => hosts.push(host()),
            Answer::Ordered(section) => {
                hosts.push(host());
                wanted.auto.push(Auto::of(site, section, 0));
            }
            Answer::OnDemand => hosts.push(host()),
            Answer::Internal => {
                hosts.push(host());
                wanted.own.push((host(), 0));
            }
            Answer::Http(why) => why.into_iter().for_each(|why| note!("{why}")),
        }
    }
    if hosts.is_empty() {
        return Ok(None);
    }
    add_own(&certs, main_sites(config), files, |_, _| {})?;
    Ok(Some(OfSites { certs, hosts, crt }))
}

/// The lines of `tls.crt_lists`, for the main addresses. `certs`: what they fall back to.
fn crt_lines(config: &Config, params: &TlsParams, all: &Arc<ServedCerts>, files: Files<'_>, certs: &ListenerCerts) -> Result<Option<crt_lists::Loaded>, String> {
    let alpn = alpn(config, &config.listen.https_opts);
    let params = TlsParams { early_data: config.listen.https_opts.early_data, ..params.clone() };
    let inherit = crt_lists::Inherit { alpn, params, client: None, place: "tls".into(), is_http: true };
    let client_sites: Vec<String> = main_sites(config).filter(|s| s.client_auth.is_some()).map(|s| s.host.clone()).collect();
    crt_lists::load(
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
    )
}

/// How a site on the main addresses is served.
enum Answer<'a> {
    /// With a certificate that is there.
    Https,
    /// With one that the authority of this section is to issue.
    Ordered(&'a str),
    /// With one of our own authority.
    Internal,
    /// With one for each name that clients ask for.
    OnDemand,
    /// Over HTTP only, and why, if the operator may wonder.
    Http(Option<String>),
}

/// `covers`: whether one of the certificates that are for all sites is for a host.
fn answer<'a>(config: &Config, site: &'a Site, covers: impl Fn(&str) -> bool) -> Result<Answer<'a>, String> {
    let host = site.host.as_str();
    let section = match &site.tls {
        TlsMode::Off => return Ok(Answer::Http(None)),
        TlsMode::Internal => return Ok(Answer::Internal),
        TlsMode::OnDemand { .. } => return Ok(Answer::OnDemand),
        TlsMode::Manual { .. } => return Ok(Answer::Https),
        TlsMode::Auto { .. } if covers(host) => return Ok(Answer::Https),
        TlsMode::Auto { section } => section,
    };
    let why = if host == "*" {
        "note: site \"*\": there is no name to get a certificate for; serving HTTP only (set tls: { cert, key } for HTTPS)".to_owned()
    } else if host.starts_with("*.") && site.dns_provider.is_none() && !acme::proves_wildcards(config, section) {
        format!(
            "warning: site {host}: only acme_challenge: dns-01 gets a certificate for a wildcard; \
             set it, or give the site tls: {{ cert, key }} or tls: off"
        )
    } else if !publicly_certifiable(host) {
        format!("note: site {host}: no public certificate possible for this name; serving HTTP only (set tls: {{ cert, key }} for HTTPS)")
    } else if config.listen.http.is_some() || !acme::needs_http(config, site, section) {
        return Ok(Answer::Ordered(section));
    } else {
        String::new()
    };
    // Nothing would answer for it: HTTP is what it falls back to, and what most authorities ask over.
    if config.listen.http.is_none() {
        return Err(format!(
            "site {host}: no certificate of tls.certs or tls.crt_lists is for this name, and listen.http is off, so \
             none can be issued: give it tls: {{ cert, key }}, or turn listen.http on"
        ));
    }
    Ok(Answer::Http(Some(why)))
}

/// The certificates that `sites` have of their own. `added` hears of each, with its sites.
fn add_own<'a>(certs: &ListenerCerts, sites: impl Iterator<Item = &'a Site>, files: Files<'_>, added: impl Fn(&files::Pair, &[String])) -> Result<(), String> {
    // Many sites may name one file: it is read once.
    let mut manual: Vec<(&Path, &Path, Vec<&Site>)> = Vec::new();
    let mut seen: HashMap<(&Path, &Path), usize> = HashMap::new();
    for site in sites {
        let TlsMode::Manual { cert, key } = &site.tls else { continue };
        let at = *seen.entry((cert, key)).or_insert(manual.len());
        if at == manual.len() {
            manual.push((cert, key, Vec::new()));
        }
        manual[at].2.push(site);
    }
    for (cert, key, sites) in &manual {
        let pair = files.pair(cert, Some(key), &format!("site {}: tls", sites[0].key()))?;
        let hosts: Vec<String> = sites.iter().map(|s| s.host.clone()).collect();
        let others = add(certs, &pair, &hosts, "tls")?;
        for site in sites.iter().filter(|s| s.host != "*" && others.contains(&s.host)) {
            note!("warning: site {}: its certificate {} is for other names, so its HTTPS clients will be refused", site.key(), pair.name);
        }
        added(&pair, &hosts);
    }
    Ok(())
}

/// Whether the worker will open the HTTPS listener: some site of the main addresses has a certificate or will
/// get one. What cannot be read is told by the worker, and until then the listener is wanted.
pub(crate) fn wants_https(config: &Config, files: Files<'_>) -> bool {
    let any = |covers: &dyn Fn(&str) -> bool| main_sites(config).any(|s| matches!(answer(config, s, covers), Ok(Answer::Https | Answer::Ordered(_) | Answer::Internal | Answer::OnDemand)));
    if any(&|_| false) {
        return true;
    }
    // Only now the files count, of which there may be very many.
    if !main_sites(config).any(|s| matches!(s.tls, TlsMode::Auto { .. })) {
        return false;
    }
    let all = Arc::new(ServedCerts::default());
    let certs = all.listener();
    let crt = fill(&certs, &config.tls, files).and_then(|()| {
        certs.publish();
        crt_lines(config, &params(&config.tls.policy, files, "tls")?, &all, files, &certs)
    });
    crt.is_err() || any(&|host| set_covers(&certs, host) || crt.as_ref().is_ok_and(|crt| crt_covers(crt.as_ref(), host)))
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
    stapled(pair, |staple, now| certs.add_with(&pair.name, &pair.cert, &pair.key, sites, staple, now)).map_err(|e| format!("{what}: {named}: {e}"))
}

/// Runs `add` with the OCSP of `pair`, and without its response if that is no good: a response gets old by itself, and
/// that must not keep the proxy from starting.
fn stapled<T>(pair: &files::Pair, add: impl Fn(uniproxy_tls::Staple<'_>, i64) -> Result<T, uniproxy_tls::Error>) -> Result<T, uniproxy_tls::Error> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let staple = uniproxy_tls::Staple { response: pair.ocsp.as_deref(), issuer: pair.issuer.as_deref(), update: pair.ocsp_update };
    match add(staple, now) {
        Err(e @ uniproxy_tls::Error::Ocsp(_)) => {
            note!("{}.ocsp: {e}: the certificate is served without it", pair.name);
            add(uniproxy_tls::Staple { response: None, ..staple }, now)
        }
        added => added,
    }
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
    let inherit = crt_lists::Inherit { alpn: t.alpn.clone(), params: p.clone(), client: t.client_auth.clone(), place: place.into(), is_http: false };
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

    /// The master opens the port if and only if a worker will listen there: nobody would answer else.
    #[test]
    fn the_port_of_https_is_wanted_exactly_when_it_is_served() {
        let dir = std::env::temp_dir().join(format!("uniproxy-wants-https-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let signed = rcgen::generate_simple_self_signed(vec!["b.test".to_string()]).unwrap();
        std::fs::write(dir.join("b.crt"), signed.cert.pem()).unwrap();
        std::fs::write(dir.join("b.key"), signed.signing_key.serialize_pem()).unwrap();
        std::fs::write(dir.join("both.pem"), signed.cert.pem() + &signed.signing_key.serialize_pem()).unwrap();
        std::fs::write(dir.join("b.list"), "both.pem\n").unwrap();
        for (tls, http, sites, wanted) in [
            // No authority gives a certificate for a.test, and those that are there are for another name.
            ("{}", "", "a.test: { to: x:1 }", false),
            ("{ crt_lists: [b.list] }", "", "a.test: { to: x:1 }", false),
            ("{ certs: [b.crt], key_del_ext: true }", "", "a.test: { to: x:1 }", false),
            ("{ certs: [b.crt], key_del_ext: true }", "", "b.test: { to: x:1 }", true),
            ("{ crt_lists: [b.list] }", "", "b.test: { to: x:1 }", true),
            ("{ crt_lists: [b.list] }", "", "\"*\": { to: x:1 }", true),
            ("{ crt_lists: [b.list] }", "", "b.test: { to: x:1, tls: off }", false),
            ("{ certs: [both.pem] }", "http: off", "b.test: { to: x:1 }", true),
            ("{}", "", "\"*\": { to: x:1 }", false),
            ("{}", "", "a.example.com: { to: x:1 }", true),
            ("{}", "", "\"*.example.com\": { to: x:1 }", false),
            ("{ acme_challenge: dns-01, acme_dns_cli: true }", "", "\"*.example.com\": { to: x:1 }", true),
            ("{ acme_challenge: tls-alpn-01 }", "http: off", "a.example.com: { to: x:1 }", true),
            ("{ acme_challenge: dns-01, acme_dns_cli: true }", "http: off", "a.example.com: { to: x:1 }", true),
            ("{}", "", "a.test: { to: x:1, tls: internal }", true),
            ("{}", "", "a.test: { to: x:1, tls: { cert: both.pem, key: both.pem } }", true),
        ] {
            let text = format!("tls: {tls}\nlisten: {{ {http} }}\nsites:\n  {sites}\n");
            let config = uniproxy_config::from_yaml(&text, "t.yaml").unwrap_or_else(|e| panic!("{text}{e:?}"));
            let none = uniproxy_tls::Issuers::default();
            let files = Files::of_config(Some(&dir), &config.tls, &none);
            let served = https(&config, &Arc::default(), files).unwrap_or_else(|e| panic!("{text}{e}")).main.is_some();
            assert_eq!((wants_https(&config, files), served), (wanted, wanted), "{text}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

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
