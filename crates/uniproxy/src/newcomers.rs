//! `add server` of the runtime API: its words are those of a `server` line of HAProxy, which the
//! importer reads. What the line leaves open comes from the backend that the server joins.

use std::path::PathBuf;
use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_addr::Addr;
use uniproxy_admin::{Made, ServerMaker};
use uniproxy_config::model::{Address, CheckKind, HealthCheck, ServerSocket};
use uniproxy_core::lb::Addrs;
use uniproxy_core::newcomer::{Newcomer, Wanted};
use uniproxy_core::overview::Mode;
use uniproxy_http::HttpService;
use uniproxy_import::{Around, SERVER_KEYWORDS, server_line};

use crate::sockopts;

pub(crate) struct Maker {
    /// Every `guid` of the configuration but those of servers, which may be gone.
    pub guids: std::collections::HashSet<String>,
    pub http: Option<Arc<HttpService>>,
    /// What the servers of each TCP listener have in common, by its name in the statistics.
    pub tcp: Vec<(String, Shared)>,
    pub acls: AclSet,
    /// Relative paths begin at the directory of the configuration.
    pub dir: Option<PathBuf>,
}

/// What a server takes from the TCP listener that it joins.
pub(crate) struct Shared {
    pub health: HealthCheck,
    pub socket: ServerSocket,
    pub alert: Option<uniproxy_core::mail::Alert>,
    /// It is a listener of UDP.
    pub datagrams: bool,
}

impl ServerMaker for Maker {
    fn keywords(&self) -> Vec<&'static str> {
        SERVER_KEYWORDS.iter().map(|(name, _)| *name).collect()
    }

    fn make(&self, mode: Mode, backend: &str, server: &str, words: &[String]) -> Result<Made, String> {
        // Reject file-reading converters in runtime expressions before `server_line` compiles them.
        for pair in words.windows(2) {
            if matches!(pair[0].as_str(), "sni" | "pool-conn-name") {
                uniproxy_core::newcomer::reject_file_converters(&pair[1], &pair[0])?;
            }
        }
        let read = |around| {
            // Pass `None` as `base_dir` so parsing the server line never opens files on disk.
            let line = server_line(around, server, words, None)?;
            let addrs = addrs(&line.backend.addr)?;
            // The loader numbers a server that writes no id: only a written number is taken.
            let written = line.backend.id_at.is_some();
            let wanted = Wanted { backend: line.backend, tls: line.tls, socket: line.socket, health: line.health };
            Ok::<_, String>((wanted, addrs, line.track, line.warnings, written))
        };
        let (mut newcomer, track, warnings, written) = match (mode, &self.http) {
            (Mode::Http, Some(http)) => {
                let proxy = http.proxy(backend).ok_or("No such backend.")?;
                let (wanted, addrs, track, warnings, written) = read(Around {
                    http: true,
                    cookies: proxy.cookie.is_some(),
                    http_checks: matches!(proxy.health.kind, CheckKind::Http),
                    fastcgi: proxy.fastcgi.as_ref().is_some_and(|app| app.is_fastcgi()),
                    fullconn: proxy.fullconn,
                })?;
                (http.newcomer(backend, &wanted, addrs)?, track, warnings, written)
            }
            _ => {
                let (_, Shared { health, socket, alert, datagrams }) = self.tcp.iter().find(|(name, _)| name == backend).ok_or("No such backend.")?;
                let (wanted, addrs, track, warnings, written) = read(Around::default())?;
                if *datagrams {
                    takes_datagrams(&wanted.backend)?;
                }
                let newcomer = Newcomer { alert: alert.clone(), ..Newcomer::new(&wanted, addrs, (health, socket), &self.acls, self.dir.clone())? };
                (newcomer, track, warnings, written)
            }
        };
        if !written {
            newcomer.spec.number = 0;
        }
        sockopts::check_newcomer(&newcomer.spec)?;
        if let Some(g) = newcomer.spec.guid.as_deref().filter(|g| self.guids.contains(*g)) {
            return Err(uniproxy_admin::guid_taken(g));
        }
        Ok(Made { newcomer, track, warnings })
    }
}

/// Whether a server can be one of UDP.
fn takes_datagrams(b: &uniproxy_config::model::Backend) -> Result<(), String> {
    let not = [
        (b.tls, "'ssl'"),
        (b.http2, "'proto h2'"),
        (b.send_proxy == uniproxy_config::model::ProxyProtocol::V1, "'send-proxy' (only 'send-proxy-v2')"),
        (matches!(b.addr, Address::Unix(_)), "a unix socket"),
    ];
    match not.into_iter().find(|(is, _)| *is) {
        Some((_, what)) => Err(format!("a server of a UDP listener cannot have {what}.")),
        None => Ok(()),
    }
}

/// Every `guid` of the configuration that is not a server's: of its routes, its TCP listeners, and the
/// listeners of its sites.
pub(crate) fn config_guids(config: &uniproxy_config::model::Config) -> std::collections::HashSet<String> {
    use uniproxy_config::model::{Action, Guid};
    let mut out = std::collections::HashSet::new();
    let mut add = |g: Option<&Guid>| out.extend(g.map(|g| g.value.clone()));
    for route in config.sites.iter().flat_map(|s| &s.routes) {
        if let Action::Proxy(proxy) = &route.action {
            add(proxy.ident.guid.as_ref());
        }
    }
    for t in config.streams() {
        add(t.ident.guid.as_ref());
        add(t.listen_opts.names.guid.as_ref());
    }
    add(config.listen.http_opts.names.guid.as_ref());
    add(config.listen.https_opts.names.guid.as_ref());
    config.listen.more.iter().for_each(|m| add(m.opts.names.guid.as_ref()));
    out
}

fn addrs(address: &Address) -> Result<Addrs, String> {
    match address {
        Address::Ip(addr) => Ok((*addr).into()),
        Address::Unix(unix) => Ok(Addr::Unix(*unix).into()),
        Address::Name { host, .. } => {
            Err(format!("{host:?} is a name, and names are not looked up for a server that is added at run time: give its address."))
        }
        Address::Any { .. } => Err(format!("a server needs a host: {address}")),
    }
}
