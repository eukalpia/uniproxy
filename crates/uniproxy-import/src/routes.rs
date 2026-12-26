//! Превращение разобранных секций в модель UniProxy: сайты с маршрутами и TCP-листенеры.
//!
//! Правила порядка HAProxy: сначала `http-request redirect` фронтенда, затем `use_backend` по порядку,
//! затем `default_backend` последним. Каждый сайт получает маршруты из всех правил, которые
//! касаются его хоста (правила без хоста касаются всех сайтов фронтенда).

mod alerts;
mod backend;
mod bandwidth;
mod bind_tls;
mod dns;
mod front_rules;
mod headers;
mod forwardfor;
mod health;
mod health_chain;
mod health_more;
pub(crate) mod health_named;
mod health_server;
mod health_values;
mod host;
mod http;
mod http3;
mod listen;
pub use self::listen::SniPolicy;
mod logs;
mod persist;
mod rules;
mod share;
mod site;
pub(crate) mod tcp_content;
mod site_compress;
mod stick;
mod site_opts;
mod tcp;
mod timeouts;
mod validate;

pub(crate) use self::bandwidth::limits;
use self::front_rules::FrontRules;
use self::http::http_frontend;
use self::logs::site_log;
use self::tcp::tcp_frontend;
use crate::extras::CacheDef;
use crate::resolvers::ResolversDef;
use crate::interp::quic::{Http3Limits, QuicBind};
use crate::interp::{Ctx, GlobalOpts, Mode, Proxy};
use std::collections::{HashMap, HashSet};
use uniproxy_config::model::{Address, BandwidthDef, Dns, FastcgiAppDef, HttpErrors, ListenOptions, LogConfig, MailersDef, PeersDef, Site, StickTableDef, TcpListener, TlsMode, TlsPolicy, UserlistDef};

/// Итог построения: адреса listener-ов, сайты и TCP-листенеры.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// `None`: в исходном конфиге такого bind нет, порт не открывается.
    pub http: Option<Address>,
    pub https: Option<Address>,
    /// Socket options of the HTTP and HTTPS listeners (object form of listen).
    pub http_opts: ListenOptions,
    pub https_opts: ListenOptions,
    /// What the HTTPS listener speaks: the default where there is none.
    pub tls: TlsPolicy,
    /// The value of `tls.ocsp`.
    pub ocsp: Option<String>,
    /// tls.certs: the files and directories that the frontends with a set of certificates use.
    pub tls_certs: Vec<uniproxy_config::model::CertRef>,
    /// tls.crt_lists: the crt-list files of the HTTPS frontends.
    pub tls_crt_lists: Vec<std::path::PathBuf>,
    /// tls.default_cert, of the HTTPS frontends.
    pub sni: listen::SniPolicy,
    /// The `acme NAME` sections, in the order of the file.
    pub acme: Vec<crate::acme::Named>,
    /// The `load ... acme` entries of the crt-store sections, for tls.crt_store.
    pub crt_store: Vec<crate::certstore::CrtStoreOut>,
    /// `acme.scheduler` of the global section, as written: `auto` or `off`.
    pub acme_scheduler: Option<String>,
    /// limits.max_connections, from maxconn in global.
    pub max_connections: Option<u32>,
    pub client_timeouts: timeouts::ClientTimeouts,
    pub log: LogConfig,
    /// The `loggers NAME` sections: their targets, as the `log` lines write them.
    pub loggers: Vec<(String, Vec<(String, usize)>)>,
    pub sites: Vec<Site>,
    pub tcp: Vec<TcpListener>,
    /// `listen.http3`: the address of HTTP/3, if there is one.
    pub http3: Option<(Address, ListenOptions)>,
    /// `limits.http3`.
    pub http3_limits: Http3Limits,
    /// `mailers` sections (HAProxy `mailers`), in order.
    pub mailers: Vec<MailersDef>,
    /// `peers` sections (HAProxy `peers`), in order.
    pub peers: Vec<PeersDef>,
    pub userlists: Vec<UserlistDef>,
    /// errors NAME sections, referenced by sites through errorfiles.
    pub http_errors: Vec<HttpErrors>,
    /// `dns`: who resolves the names of servers (from the `resolvers` sections).
    pub dns: Dns,
    /// The `resolvers` sections that `do-resolve` rules name.
    pub resolvers: Vec<(String, uniproxy_config::model::Resolver)>,
    /// The stick tables that `stick` lines keep clients in (`stick_tables` of the output).
    pub stick_tables: Vec<StickTableDef>,
    /// run.node and run.description, from `node` and `description` of global.
    pub node: Option<String>,
    pub description: Option<String>,
    /// run.worker_id, from `worker-id` of global.
    pub worker_id: Option<String>,
    /// `server_state.file` of the output, from `server-state-file` joined with `server-state-base`.
    pub server_state: Option<String>,
    /// `stats_file` of the output, from `stats-file`.
    pub stats_file: Option<String>,
    /// `ssl-load-extra-del-ext`: the global `tls` block says `key_del_ext`.
    pub key_del_ext: bool,
    pub stop: crate::interp::stop::Stop,
    /// `tune.h2.*` and `tune.http.maxhdr`: the limits block of the output.
    pub tune: crate::interp::Tune,
    /// The global `set-var` and `set-var-fmt`: `set_vars` of the output.
    pub set_vars: Vec<crate::interp::SetVar>,
    /// The arguments of `http-err-codes` and `http-fail-codes`: `http_err_codes` and `http_fail_codes`.
    pub http_err: Vec<String>,
    pub http_fail: Vec<String>,
    /// `user`, `group` and the limits of the process: the run block of the output.
    pub process: crate::interp::Process,
    /// The `fcgi-app` sections, as `fastcgi_apps` of the output.
    pub fastcgi_apps: Vec<FastcgiAppDef>,
    /// The `ring` sections, as `rings` of the output.
    pub rings: Vec<crate::rings::RingOut>,
    /// The `log-forward` sections, as `log_forwards` of the output.
    pub log_forwards: Vec<crate::log_forwards::ForwardOut>,
    /// `listen.acls`, `listen.tcp_request` and `listen.quic_initial`.
    pub front: FrontRules,
    /// `bandwidth`: the limits of the `bwlim` filters.
    pub bandwidth: Vec<BandwidthDef>,
}

pub fn build(
    proxies: &[Proxy],
    caches: &HashMap<String, CacheDef>,
    userlists: Vec<UserlistDef>,
    pages: Vec<HttpErrors>,
    globals: &GlobalOpts,
    resolvers: &HashMap<String, ResolversDef>,
    cx: &mut Ctx<'_>,
) -> Built {
    let page_names: HashSet<String> = pages.iter().map(|p| p.name.clone()).collect();
    let lists: HashSet<String> = userlists.iter().map(|u| u.name.clone()).collect();
    let backends: HashMap<&str, &Proxy> = proxies
        .iter()
        .filter(|p| p.is_backend())
        .filter_map(|p| p.name.as_deref().map(|n| (n, p)))
        .collect();

    let stick_tables = stick::tables(proxies, cx);
    // From now on a rule for a table that is not there is an error.
    cx.acls = cx.acls.clone().with_tables(stick_tables.iter().map(|t| t.name.clone()));
    let front = front_rules::of(proxies, globals.tune.quic.listen != Some(false), &lists, cx);

    let mut http: Option<(Address, usize)> = None;
    let mut https: Option<(Address, usize)> = None;
    let mut http_opts: listen::Slot<ListenOptions> = None;
    let mut https_opts: listen::Slot<ListenOptions> = None;
    let mut tls: listen::Slot<TlsPolicy> = None;
    // The set of certificates of tls.certs: one for the whole config, from the frontends that use one.
    let mut tls_certs: Option<(Vec<uniproxy_config::model::CertRef>, usize)> = None;
    // The same for tls.crt_lists: the crt-list files of the HTTPS frontends.
    let mut tls_crt_lists: Option<(Vec<std::path::PathBuf>, usize)> = None;
    let mut sni: listen::Slot<listen::SniPolicy> = None;
    let mut sites: Vec<Site> = Vec::new();
    let mut site_line: HashMap<String, usize> = HashMap::new();
    let mut tcp: Vec<TcpListener> = Vec::new();
    // The TCP frontends that name each backend, with their lines: a backend used by more than one
    // gets a pool of its own in each, so the limits of its servers are not shared.
    let mut tcp_users: HashMap<String, Vec<usize>> = HashMap::new();
    // The backends whose `id` and `guid` a TCP route already has.
    let mut tcp_idents: HashSet<String> = HashSet::new();
    let mut quic: Vec<QuicBind> = Vec::new();

    for p in proxies.iter().filter(|p| p.is_frontend()) {
        match p.mode {
            Mode::Http => {
                for b in &p.binds {
                    let slot = if b.ssl { &mut https } else { &mut http };
                    let label = if b.ssl { "HTTPS" } else { "HTTP" };
                    let sock = if b.ssl { &mut https_opts } else { &mut http_opts };
                    listen::merge_sock(sock, p, b, label, cx);
                    if b.ssl {
                        listen::merge_tls(&mut tls, b, cx);
                    }
                    match slot {
                        None => *slot = Some((b.addr.clone(), b.line)),
                        Some((addr, _)) if *addr == b.addr => {}
                        Some((addr, first)) => {
                            let msg = format!(
                                "несколько {label}-адресов не переносится: UniProxy слушает один адрес {label} (уже {}, строка {first})",
                                addr_text(addr)
                            );
                            cx.diags.error(b.line, msg);
                        }
                    }
                }
                http3::frontend(p, &mut quic, cx);
                if p.binds.iter().any(|b| b.ssl) {
                    let policy = site::sni_of(p, cx);
                    listen::merge_sni(&mut sni, policy, p.line, cx);
                }
                let crt_lists = site::crt_lists_of(p);
                if globals.crt_base.is_some() {
                    for file in &crt_lists {
                        crate::crt_list_file::refuse_relative_names(&file.display().to_string(), p.line, cx.base_dir, cx);
                    }
                }
                if !crt_lists.is_empty() {
                    match &tls_crt_lists {
                        None => tls_crt_lists = Some((crt_lists, p.line)),
                        Some((first, _)) if *first == crt_lists => {}
                        Some((_, first_line)) => cx.diags.error(
                            p.line,
                            format!("у фронтендов разные crt-list (первый на строке {first_line}): UniProxy держит один набор tls.crt_lists"),
                        ),
                    }
                }
                if let Some(paths) = site::pool_of(p) {
                    match &tls_certs {
                        None => tls_certs = Some((paths, p.line)),
                        Some((first, _)) if *first == paths => {}
                        Some((_, first_line)) => cx.diags.error(
                            p.line,
                            format!("у фронтендов разные наборы сертификатов (первый на строке {first_line}): UniProxy держит один набор tls.certs"),
                        ),
                    }
                }
                let logs = site_log(p, globals, cx);
                for (mut site, line) in http_frontend(p, &backends, caches, &lists, &page_names, cx) {
                    site.log = logs.clone();
                    if let Some(first) = site_line.get(&site.host) {
                        // Пара фронтендов HTTP и HTTPS с одинаковыми правилами — один сайт.
                        let twin = sites.iter_mut().find(|s| s.host == site.host);
                        if let Some(twin) = twin
                            && same_but_tls(twin, &site)
                        {
                            if twin.tls == TlsMode::Off {
                                twin.tls = site.tls;
                            }
                            continue;
                        }
                        let msg = format!(
                            "хост {} уже обслуживается фронтендом на строке {first}: UniProxy держит один набор маршрутов на хост",
                            site.host
                        );
                        cx.diags.error(line, msg);
                        continue;
                    }
                    site_line.insert(site.host.clone(), line);
                    sites.push(site);
                }
            }
            Mode::Tcp => {
                for name in tcp::backend_names(p) {
                    tcp_users.entry(name).or_default().push(p.line);
                }
                site_compress::tcp_frontend_check(p, cx);
                http3::tcp_frontend(p, cx);
                let logs = site_log(p, globals, cx);
                tcp.extend(tcp_frontend(p, &backends, &lists, &mut tcp_idents, cx).into_iter().map(|mut l| {
                    l.log = logs.clone();
                    l
                }));
            }
        }
    }
    tcp::share_note(&tcp_users, cx);

    let (h3_listen, h3_limits) = http3::finish(&quic, &globals.tune.quic, cx);
    share::backends(&mut sites);
    let mut logs = logs::build(proxies, globals);
    logs::hoist(&mut logs.log, &mut sites, &mut tcp);
    let dns = dns::build(proxies, resolvers, globals.acme_dns_check, cx);
    let named = dns::named(proxies, resolvers, cx);
    crate::server_state::join_bases(&mut sites, &mut tcp, globals.server_state_base.as_ref().map(|(b, _)| b.as_str()));
    Built {
        mailers: Vec::new(),
        peers: Vec::new(),
        http: http.map(|(a, _)| a),
        https: https.map(|(a, _)| a),
        http_opts: http_opts.map(|(o, _)| o).unwrap_or_default(),
        https_opts: https_opts.map(|(o, _)| o).unwrap_or_default(),
        ocsp: cx.tls_defaults.ocsp.written(),
        tls: tls.map_or_else(|| cx.tls_defaults.all.clone(), |(t, _)| t),
        tls_certs: tls_certs.map(|(paths, _)| paths).unwrap_or_default(),
        tls_crt_lists: tls_crt_lists.map(|(paths, _)| paths).unwrap_or_default(),
        sni: sni.map(|(policy, _)| policy).unwrap_or_default(),
        acme: Vec::new(),
        crt_store: Vec::new(),
        acme_scheduler: None,
        max_connections: logs.max_connections,
        client_timeouts: timeouts::of_clients(proxies, cx),
        log: logs.log,
        loggers: Vec::new(),
        sites,
        tcp,
        http3: h3_listen,
        http3_limits: h3_limits,
        userlists,
        http_errors: pages,
        dns,
        resolvers: named,
        stick_tables,
        front,
        node: globals.node.as_ref().map(|(n, _)| n.clone()),
        description: globals.description.as_ref().map(|(t, _)| t.clone()),
        worker_id: globals.worker_id.as_ref().map(|(id, _)| id.clone()),
        server_state: crate::server_state::file_of(globals),
        stats_file: globals.stats_file.as_ref().map(|(f, _)| f.clone()),
        key_del_ext: globals.key_del_ext,
        stop: globals.stop,
        tune: globals.tune.clone(),
        set_vars: globals.set_vars.clone(),
        http_err: globals.http_err.clone(),
        http_fail: globals.http_fail.clone(),
        process: globals.process.clone(),
        fastcgi_apps: Vec::new(),
        rings: Vec::new(),
        log_forwards: Vec::new(),
        bandwidth: Vec::new(),
    }
}

/// Отличаются ли сайты только TLS (и местом в исходном файле).
fn same_but_tls(a: &Site, b: &Site) -> bool {
    let text = |s: &Site| crate::emit::site_text(&Site { tls: TlsMode::Off, ..s.clone() });
    (a.tls == TlsMode::Off || b.tls == TlsMode::Off || a.tls == b.tls) && text(a) == text(b)
}

fn addr_text(a: &Address) -> String {
    a.to_string()
}

/// Цель маршрутизации по умолчанию: `default_backend`, а для `listen` — сам себя.
fn default_target(p: &Proxy) -> Option<(String, usize)> {
    if let Some(d) = &p.default_backend {
        return Some(d.clone());
    }
    if p.kind == crate::sections::Kind::Listen && !p.servers.is_empty() {
        return p.name.clone().map(|n| (n, p.line));
    }
    None
}
