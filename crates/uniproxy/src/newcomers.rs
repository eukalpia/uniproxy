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
}

impl ServerMaker for Maker {
    fn keywords(&self) -> Vec<&'static str> {
        SERVER_KEYWORDS.iter().map(|(name, _)| *name).collect()
    }

    fn make(&self, mode: Mode, backend: &str, server: &str, words: &[String]) -> Result<Made, String> {
        let dir = self.dir.as_deref();
        let read = |around| {
            let line = server_line(around, server, words, dir)?;
            let addrs = addrs(&line.backend.addr)?;
            let wanted = Wanted { backend: line.backend, tls: line.tls, socket: line.socket, health: line.health };
            Ok::<_, String>((wanted, addrs, line.track, line.warnings))
        };
        let (newcomer, track, warnings) = match (mode, &self.http) {
            (Mode::Http, Some(http)) => {
                let proxy = http.proxy(backend).ok_or("No such backend.")?;
                let (wanted, addrs, track, warnings) = read(Around {
                    http: true,
                    cookies: proxy.cookie.is_some(),
                    http_checks: matches!(proxy.health.kind, CheckKind::Http),
                    fastcgi: proxy.fastcgi.is_some(),
                    fullconn: proxy.fullconn,
                })?;
                (http.newcomer(backend, &wanted, addrs)?, track, warnings)
            }
            _ => {
                let (_, Shared { health, socket, alert }) = self.tcp.iter().find(|(name, _)| name == backend).ok_or("No such backend.")?;
                let (wanted, addrs, track, warnings) = read(Around::default())?;
                let newcomer = Newcomer { alert: alert.clone(), ..Newcomer::new(&wanted, addrs, (health, socket), &self.acls, self.dir.clone())? };
                (newcomer, track, warnings)
            }
        };
        sockopts::check_newcomer(&newcomer.spec)?;
        Ok(Made { newcomer, track, warnings })
    }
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
