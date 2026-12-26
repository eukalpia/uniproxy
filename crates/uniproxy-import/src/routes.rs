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
mod listeners;
mod logs;
mod persist;
mod plain;
mod rules;
mod share;
mod site;
pub(crate) mod tcp_content;
mod site_compress;
mod stats_page;
mod stick;
mod site_opts;
mod tcp;
mod timeouts;
mod track;
mod validate;

pub(crate) use self::bandwidth::limits;
use self::front_rules::FrontRules;
use self::http::http_frontend;
use self::listeners::{Front, Listeners, Shelf, on_transport};
use self::logs::site_log;
use self::tcp::tcp_frontend;
use crate::extras::CacheDef;
use crate::resolvers::ResolversDef;
use crate::interp::quic::{Http3Limits, QuicBind};
use crate::interp::{Ctx, GlobalOpts, Mode, Proxy};
use std::collections::{HashMap, HashSet};
use uniproxy_config::model::{Address, BandwidthDef, CertRef, Dns, FastcgiAppDef, HttpErrors, ListenOptions, LogConfig, MailersDef, MoreListen, PeersDef, Site, SpoeEngine, StickTableDef, TcpListener, TlsMode, TlsPolicy, UserlistDef};

/// Итог построения: адреса listener-ов, сайты и TCP-листенеры.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// `None`: в исходном конфиге такого bind нет, порт не открывается.
    pub http: Option<(Address, ListenOptions)>,
    pub https: Option<(Address, ListenOptions)>,
    /// `listen.more`: the frontends with addresses of their own.
    pub more: Vec<MoreListen>,
    /// What the HTTPS listener speaks: the default where there is none.
    pub tls: TlsPolicy,
    /// The value of `tls.ocsp`.
    pub ocsp: Option<String>,
    /// tls.certs: the files and directories that the frontends with a set of certificates use.
    pub tls_certs: Vec<CertRef>,
    /// tls.crt_lists: the crt-list files of the HTTPS frontends.
    pub tls_crt_lists: Vec<std::path::PathBuf>,
    /// tls.default_cert, of the HTTPS frontends.
    pub sni: listen::SniPolicy,
    /// The `acme NAME` sections, in the order of the file.
    pub acme: Vec<crate::acme::Named>,
    /// `tls.cert_options`: the OCSP of single certificates of the crt-store sections.
    pub cert_options: Vec<uniproxy_config::model::CertOptions>,
    /// `tls.jwt_certs`: name and file.
    pub jwt_certs: Vec<(String, std::path::PathBuf)>,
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
    /// run.anon_key, from `anonkey`.
    pub anon_key: Option<u32>,
    /// `listen.command_sockets` and `api.session_timeout`
    pub stats: crate::interp::command_sockets::Stats,
    /// `api.max_payload`
    pub max_payload: Option<u64>,
    /// More lines of `run`, key and value.
    pub run_lines: Vec<(&'static str, String)>,
    /// run.worker_id, from `worker-id` of global.
    pub worker_id: Option<String>,
    /// `server_state.file` of the output, from `server-state-file` joined with `server-state-base`.
    pub server_state: Option<String>,
    /// `stats_file` of the output, from `stats-file`.
    pub stats_file: Option<String>,
    /// `ssl-load-extra-del-ext`: the global `tls` block says `key_del_ext`.
    pub key_del_ext: bool,
    /// `tune.ssl.keylog on`.
    pub keylog: bool,
    /// `issuers-chain-path`: `tls.issuers`.
    pub issuers: Option<String>,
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
    /// `spoe`: SPOE external agent engines resolved from `filter spoe`.
    pub spoe: Vec<SpoeEngine>,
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
    let proxies = &*stats_page::with_names(proxies);
    let page_names: HashSet<String> = pages.iter().map(|p| p.name.clone()).collect();
    let lists: HashSet<String> = userlists.iter().map(|u| u.name.clone()).collect();
    let backends: HashMap<&str, &Proxy> = proxies
        .iter()
        .filter(|p| p.is_backend())
        .filter_map(|p| p.name.as_deref().map(|n| (n, p)))
        .collect();

    cx.tracked = track::tracked(proxies);
    let stick_tables = stick::tables(proxies, cx);
    // From now on a rule for a table that is not there is an error.
    cx.acls = cx.acls.clone().with_tables(stick_tables.iter().map(|t| t.name.clone()));

    let mut fronts: Vec<Front<'_>> = Vec::new();
    let mut tcp: Vec<TcpListener> = Vec::new();
    // The TCP frontends that name each backend, with their lines: a backend used by more than one
    // gets a pool of its own in each, so the limits of its servers are not shared.
    let mut tcp_users: HashMap<String, Vec<usize>> = HashMap::new();
    cx.dns = dns::build(proxies, resolvers, globals.acme_dns_check, cx);
    // The backends whose `id` and `guid` a TCP route already has.
    let mut tcp_idents: HashSet<String> = HashSet::new();

    for p in proxies.iter().filter(|p| p.is_frontend()) {
        match p.mode {
            Mode::Http => {
                let logs = site_log(p, globals, cx);
                let mut sites = http_frontend(p, &backends, caches, &lists, &page_names, cx);
                sites.iter_mut().for_each(|(site, _)| site.log = logs.clone());
                fronts.push(Front { p, sites });
            }
            Mode::Tcp => {
                for name in tcp::backend_names(p) {
                    tcp_users.entry(name).or_default().push(p.line);
                }
                site_compress::tcp_frontend_check(p, cx);
                http3::tcp_frontend(p, cx);
                let path_bases = crate::bases::of(globals);
                for b in &p.binds {
                    for file in bind_tls::crt_list_files(b) {
                        crate::crt_list_file::refuse_relative_names(&file.display().to_string(), b.line, cx.base_dir, &path_bases, cx);
                    }
                }
                let logs = site_log(p, globals, cx);
                tcp.extend(tcp_frontend(p, &backends, &lists, &mut tcp_idents, cx).into_iter().map(|mut l| {
                    l.log = logs.clone();
                    l
                }));
            }
            Mode::Spop => {}
        }
    }
    tcp::share_note(&tcp_users, cx);

    let listeners = Listeners::of(&fronts, cx);
    let main_of = |i: usize| (fronts[i].p, listeners.main_of(i));
    let on_main: Vec<_> = (0..fronts.len()).map(main_of).filter(|(_, (http, https))| *http || *https).collect();
    let front = front_rules::of(&on_main, globals.tune.quic.listen != Some(false), &lists, cx);
    let mut quic: Vec<QuicBind> = Vec::new();
    for (i, f) in fronts.iter().enumerate() {
        // (What another address may not have is told of with it.)
        if listeners.main_of(i).1 || !f.p.binds.iter().any(|b| b.ssl) {
            http3::frontend(f.p, &mut quic, cx);
        }
    }
    let tls = tls_of_all(&fronts, &listeners, globals, cx);
    let mut to_https = None;
    let mut shelf = Shelf::default();
    for (i, f) in fronts.iter().enumerate() {
        let on @ (http, https) = listeners.main_of(i);
        if !http && !https {
            continue;
        }
        if http {
            to_https = to_https.or_else(|| plain::to_https(f.p));
        }
        for (site, line) in f.sites.iter().cloned() {
            let mut site = on_transport(site, https);
            stats_page::guard(&mut site, &front.rules, &front.acls, cx);
            shelf.put(site, line, on, cx);
        }
    }
    if let Some(redirect) = &to_https {
        redirect.say_what_is_lost(cx);
    }
    let Shelf { mut sites, transport } = shelf;
    let (http, https) = (listeners.main(false), listeners.main(true));
    if http.is_some() && https.is_some() {
        plain::keep_apart(&mut sites, &transport, to_https.as_ref(), &lists, cx);
    } else if to_https.as_ref().is_some_and(|r| r.always) && sites.is_empty() {
        cx.diags.warn(0, "фронтенд только перенаправляет на HTTPS, а фронтенда с TLS нет: переносить нечего");
    }
    let (more, of_more) = listeners.more(&fronts, &lists, cx);
    sites.extend(of_more);

    let tls_policy = tls.policy.map_or_else(|| cx.tls_defaults.all.clone(), |(t, _)| t);
    let (h3_listen, h3_limits) = http3::finish(&quic, &globals.tune.quic, &tls_policy, cx);
    // `tcp[].tls` inherits top-level `tls.ticket_keys` when decoding YAML unless tickets are off.
    if tls_policy.ticket_keys.is_some() {
        for (l, src_line) in tcp.iter().zip(
            proxies
                .iter()
                .filter(|p| p.is_frontend() && p.mode == Mode::Tcp)
                .flat_map(|p| p.binds.iter().map(|b| b.line)),
        ) {
            if let Some(tt) = &l.tls
                && tt.policy.tickets
                && tt.policy.ticket_keys.is_none()
            {
                cx.diags.error(
                    src_line,
                    "TCP-слушатель без tls-ticket-keys унаследовал бы tls.ticket_keys HTTPS-слушателя: задайте tls-ticket-keys явно или отключите билеты (no-tls-tickets)",
                );
            }
        }
    }
    share::backends(&mut sites, proxies, cx);
    let names: HashMap<String, Vec<String>> = fronts.iter().enumerate().filter_map(|(i, f)| Some((f.p.name.clone()?, listeners.names_of(i)))).collect();
    stats_page::scopes(&mut sites, &tcp, proxies, &names, cx);
    track::check(&sites, &tcp, cx);
    for compress in sites.iter_mut().filter_map(|s| s.compress.as_mut()) {
        compress.level = globals.tune.compress_level;
    }
    let mut logs = logs::build(proxies, globals);
    logs::hoist(&mut logs.log, &mut sites, &mut tcp);
    let dns = Dns { accept: globals.accept_family, ..std::mem::take(&mut cx.dns) };
    let named = dns::named(proxies, resolvers, cx);
    crate::server_state::join_bases(&mut sites, &mut tcp, globals.server_state_base.as_ref().map(|(b, _)| b.as_str()));
    Built {
        mailers: Vec::new(),
        peers: Vec::new(),
        http,
        https,
        more,
        ocsp: cx.tls_defaults.ocsp.written(),
        tls: tls_policy,
        tls_certs: tls.certs.map(|(paths, _)| paths).unwrap_or_default(),
        tls_crt_lists: tls.crt_lists.map(|(paths, _)| paths).unwrap_or_default(),
        sni: tls.sni.map(|(policy, _)| policy).unwrap_or_default(),
        acme: Vec::new(),
        cert_options: Vec::new(),
        jwt_certs: Vec::new(),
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
        anon_key: globals.anon_key,
        stats: globals.stats.clone(),
        max_payload: globals.max_payload,
        run_lines: globals.run_lines.clone(),
        worker_id: globals.worker_id.as_ref().map(|(id, _)| id.clone()),
        server_state: crate::server_state::file_of(globals),
        stats_file: globals.stats_file.as_ref().map(|(f, _)| f.clone()),
        key_del_ext: globals.key_del_ext,
        keylog: cx.tls_defaults.keylog,
        issuers: globals.issuers.clone(),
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
        spoe: Vec::new(),
    }
}

/// What `tls` of the output says of all listeners, from the binds of all frontends: each with the line that
/// has said it first.
#[derive(Default)]
struct Tls {
    policy: listen::Slot<TlsPolicy>,
    /// `tls.certs`: one set for the whole configuration, from the frontends that use one.
    certs: listen::Slot<Vec<CertRef>>,
    /// `tls.crt_lists`, the same way.
    crt_lists: listen::Slot<Vec<std::path::PathBuf>>,
    sni: listen::Slot<listen::SniPolicy>,
}

fn tls_of_all(fronts: &[Front<'_>], listeners: &Listeners, globals: &GlobalOpts, cx: &mut Ctx<'_>) -> Tls {
    let mut tls = Tls::default();
    // What the main address says goes first: its default certificate is that of the others too.
    let (main, others): (Vec<_>, Vec<_>) = fronts.iter().enumerate().filter(|(_, f)| f.p.binds.iter().any(|b| b.ssl)).partition(|(i, _)| listeners.main_of(*i).1);
    let main_ones = main.len();
    for (n, (_, f)) in main.into_iter().chain(others).enumerate() {
        let p = f.p;
        p.binds.iter().filter(|b| b.ssl).for_each(|b| listen::merge_tls(&mut tls.policy, b, cx));
        let mut policy = site::sni_of(p, cx);
        let own = |s: &Site| s.host == "*" && matches!((&s.tls, &policy.default_cert), (TlsMode::Manual { cert, .. }, Some(CertRef::Path(p) | CertRef::Pair { cert: p, .. })) if p == cert);
        if n >= main_ones && f.sites.iter().any(|(s, _)| own(s)) {
            // The site `*` of an address of its own shows its certificate to whoever asks for nobody.
            policy.default_cert = tls.sni.as_ref().and_then(|(first, _)| first.default_cert.clone());
        }
        listen::merge_sni(&mut tls.sni, policy, p.line, cx);
        let path_bases = crate::bases::of(globals);
        let crt_lists = site::crt_lists_of(p);
        for file in &crt_lists {
            crate::crt_list_file::refuse_relative_names(&file.display().to_string(), p.line, cx.base_dir, &path_bases, cx);
        }
        if !crt_lists.is_empty() {
            match &tls.crt_lists {
                None => tls.crt_lists = Some((crt_lists, p.line)),
                Some((first, _)) if *first == crt_lists => {}
                Some((_, first_line)) => cx.diags.error(
                    p.line,
                    format!("у фронтендов разные crt-list (первый на строке {first_line}): UniProxy держит один набор tls.crt_lists"),
                ),
            }
        }
        if let Some(paths) = site::pool_of(p) {
            match &tls.certs {
                None => tls.certs = Some((paths, p.line)),
                Some((first, _)) if *first == paths => {}
                Some((_, first_line)) => cx.diags.error(
                    p.line,
                    format!("у фронтендов разные наборы сертификатов (первый на строке {first_line}): UniProxy держит один набор tls.certs"),
                ),
            }
        }
    }
    tls
}

/// Отличаются ли сайты только TLS (и местом в исходном файле).
fn same_but_tls(a: &Site, b: &Site) -> bool {
    let text = |s: &Site| crate::emit::site_text(&Site { tls: TlsMode::Off, ..s.clone() });
    (a.tls == TlsMode::Off || b.tls == TlsMode::Off || a.tls == b.tls) && text(a) == text(b)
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
