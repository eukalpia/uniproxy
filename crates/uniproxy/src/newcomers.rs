//! `add server` of the runtime API: its words are those of a `server` line of HAProxy, which the
//! importer reads. What the line leaves open comes from the backend that the server joins.

use std::path::PathBuf;
use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_addr::Addr;
use uniproxy_admin::{Made, ServerMaker};
use uniproxy_config::model::{Address, CheckKind, HealthCheck};
use uniproxy_core::lb::Addrs;
use uniproxy_core::newcomer::{Newcomer, Wanted};
use uniproxy_core::overview::Mode;
use uniproxy_http::HttpService;
use uniproxy_import::{Around, SERVER_KEYWORDS, server_line};

pub(crate) struct Maker {
    pub http: Option<Arc<HttpService>>,
    /// The checks of the TCP listeners, by the names of these in the statistics.
    pub tcp: Vec<(String, HealthCheck, Option<uniproxy_core::mail::Alert>)>,
    pub acls: AclSet,
    /// Relative paths begin at the directory of the configuration.
    pub dir: Option<PathBuf>,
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
            Ok::<_, String>((Wanted { backend: line.backend, tls: line.tls, health: line.health }, addrs, line.track, line.warnings))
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
                let (_, shared, alert) = self.tcp.iter().find(|(name, ..)| name == backend).ok_or("No such backend.")?;
                let (wanted, addrs, track, warnings) = read(Around::default())?;
                let newcomer = Newcomer { alert: alert.clone(), ..Newcomer::new(&wanted, addrs, shared, &self.acls, self.dir.clone())? };
                (newcomer, track, warnings)
            }
        };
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
