//! Where a request is: the frontend it came through, the site it is for and, once it is chosen,
//! its route; and what rules and logs can ask of them.

use std::borrow::Cow;

use uniproxy_acl::fact::{Fact, Of, Stage};
use uniproxy_acl::sample::Sample;
use uniproxy_core::gate::Gate;
use uniproxy_core::lb::Pool;
use uniproxy_core::proxy_protocol::Tlvs;

use crate::exchange::Exchange;
use crate::service::{ProxyRoute, Worker};
use crate::timeline::Arrival;
use crate::txn::Txn;

#[derive(Clone, Copy)]
pub(crate) struct Place<'a> {
    pub w: &'a Worker,
    /// The frontend is that of the clients that speak TLS.
    pub tls: bool,
    pub site: Option<usize>,
    pub route: Option<usize>,
}

impl<'a> Place<'a> {
    /// Writes a `debug` line to the global log: the prefix, then the sample with its control bytes
    /// escaped. Without a global log the line has nowhere to go.
    pub(crate) fn debug_line(&self, prefix: &str, sample: &[u8]) {
        let w = self.w;
        let (Some(logs), Some(spec)) = (w.log.as_ref(), w.svc.log.global.as_ref()) else { return };
        let Some(log) = logs.get(spec.handle) else { return };
        log.log(|lb| {
            lb.push_logline(prefix.as_bytes());
            lb.push_str(": ");
            lb.push_logline(sample);
        });
    }

    /// Whether the site wants the headers of proxies heeded in a request with this target
    /// (`options.proxy_headers`).
    pub(crate) fn speaks_to_proxy(&self, target: &[u8]) -> bool {
        self.site.is_some_and(|site| self.w.svc.site_ext[site].options.proxy_headers) && !matches!(target.first(), None | Some(b'/' | b'*'))
    }

    fn gate(&self) -> &'a Gate {
        self.w.svc.gate(self.tls)
    }

    fn proxy(&self, route: Option<usize>) -> Option<&'a ProxyRoute> {
        self.w.svc.routes[route?].proxy()
    }

    /// The servers of the route.
    pub fn pool(&self) -> Option<&'a Pool> {
        self.proxy(self.route).map(|p| &*p.pool)
    }

    /// The name of the route in the log and in the statistics.
    pub fn backend(&self) -> Option<&'a str> {
        self.route.map(|r| self.w.svc.route_names[r].as_str())
    }

    /// The counter that the fetch `name` gives (7.3.2). `arg` names the frontend, the backend or
    /// the server; without it, it is that of the request.
    pub fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        match name.split('_').next()? {
            "srv" => self.of_server(name, arg?),
            "fe" => self.of_frontend(name, arg),
            _ => match name {
                "dst_conn" => Some(self.gate().open() as i64),
                "act_conn" => Some(self.gate().global().open() as i64),
                "thread" => Some(self.w.thread_index as i64),
                _ => {
                    let route = self.named(arg)?;
                    match name {
                        "be_sess_rate" => i64::try_from(self.w.svc.stats.backend_rate(self.w.svc.ids.backends[route])).ok(),
                        _ => self.proxy(Some(route))?.pool.counter(name),
                    }
                }
            },
        }
    }

    /// The route of that name, or that of the request.
    fn named(&self, backend: Option<&str>) -> Option<usize> {
        match backend {
            Some(name) => self.w.svc.routes_by_name.get(name).copied(),
            None => self.route,
        }
    }

    fn of_frontend(&self, name: &str, frontend: Option<&str>) -> Option<i64> {
        let svc = &self.w.svc;
        let tls = match frontend {
            Some(f) => svc.gates.iter().position(|g| g.name() == f)? == 1,
            None => self.tls,
        };
        let id = if tls { svc.ids.https } else { svc.ids.http };
        i64::try_from(match name {
            "fe_conn" => svc.gate(tls).open() as u64,
            "fe_sess_rate" => svc.stats.connection_rate(id),
            "fe_req_rate" => svc.stats.request_rate(id),
            // `fe_exists`: the frontend is there (the lookup above found it).
            "fe_exists" => 1,
            _ => return None,
        })
        .ok()
    }

    /// `server`: `[<backend>/]<server>`.
    fn of_server(&self, name: &str, server: &str) -> Option<i64> {
        let (backend, server) = server.split_once('/').map_or((None, server), |(b, s)| (Some(b), s));
        let route = self.named(backend)?;
        let pool = &self.proxy(Some(route))?.pool;
        let server = pool.server_named(server)?;
        match name {
            "srv_sess_rate" => i64::try_from(self.w.svc.stats.server_rate(server.tally()?)).ok(),
            _ => server.counter(name),
        }
    }

    /// Names and limits, as they are in the configuration.
    pub fn fact(&self, which: Fact) -> Option<Sample<'a>> {
        let svc = &self.w.svc;
        let frontend = || (self.gate().name(), if self.tls { svc.ids.https } else { svc.ids.http }.index() + 1);
        // The numbers of `show stat`: the frontends come first.
        let backend = || match self.route {
            Some(r) => (svc.route_names[r].as_str(), svc.gates.len() + svc.ids.backends[r].index() + 1),
            None => frontend(),
        };
        let route = || self.proxy(self.route);
        let time = match which {
            Fact::FrontendName => return Some(Sample::Str(frontend().0.as_bytes().into())),
            Fact::FrontendId => return Some(Sample::Int(frontend().1 as i64)),
            Fact::ListenerId => return Some(Sample::Int(i64::from(svc.listeners[usize::from(self.tls)].id))),
            Fact::ListenerName => {
                let name = svc.listeners[usize::from(self.tls)].name.as_deref()?;
                return Some(Sample::Str(Cow::Borrowed(name.as_bytes())));
            }
            Fact::BackendName => return Some(Sample::Str(backend().0.as_bytes().into())),
            Fact::BackendId => return Some(Sample::Int(backend().1 as i64)),
            Fact::MaxRetries(_) => return Some(Sample::Int(i64::from(route()?.retries))),
            Fact::Timeout(Stage::Tarpit, of) => {
                let of_route = self.route.filter(|_| of != Of::Frontend).map(|r| &svc.route_rules[r].0);
                of_route.or_else(|| Some(&svc.site_rules[self.site?].req))?.tarpit_delay()
            }
            Fact::Timeout(Stage::Connect, _) => route()?.connect,
            Fact::Timeout(Stage::Queue, _) => route()?.queue,
            Fact::Timeout(Stage::Server, _) => route()?.request,
            Fact::Timeout(Stage::Tunnel, _) => route()?.tunnel.server,
            Fact::Timeout(Stage::Client, _) => route()?.client,
            _ => return None,
        };
        Some(in_ms(time))
    }
}

/// All that is known of a request: where it is, and how far it has got.
pub(crate) struct Known<'a> {
    pub place: Place<'a>,
    pub came: &'a Arrival,
    pub txn: Option<&'a Txn>,
    /// `None` as long as the rules on the request run.
    pub ex: Option<&'a Exchange>,
    /// The fields of the PROXY header that came first.
    pub announced: Option<&'a Tlvs>,
}

impl<'a> Known<'a> {
    pub fn fact(&self, which: Fact) -> Option<Sample<'a>> {
        let last_rule = || self.txn?.last_rule();
        match which {
            Fact::Announced(kind) => Some(Sample::Str(self.announced?.get(kind)?.into())),
            Fact::Cost(what) => uniproxy_core::task_cost::sample(what),
            Fact::FirstRequest => Some(Sample::Bool(self.came.first)),
            Fact::Anomaly => self.ex.map(|ex| Sample::Bool(crate::access_log::is_anomalous(ex))),
            Fact::Forwarded => self.ex.map(|ex| Sample::Bool(ex.server.is_some())),
            Fact::ClientStream => Some(Sample::Int(self.came.stream as i64)),
            Fact::LastRuleFile => Some(Sample::Str(last_rule()?.file.clone().into_bytes().into())),
            Fact::LastRuleLine => Some(Sample::Int(i64::from(last_rule()?.line))),
            Fact::LastEntity => last_rule().map(|r| Sample::Str(format!("{}:{}", r.file, r.line).into_bytes().into())),
            Fact::WaitingEntity => Some(Sample::Str(self.txn?.holder()?.as_bytes().into())),
            Fact::ServerName => {
                let server = self.ex?.tried.as_ref()?;
                Some(Sample::Str(server.name().as_bytes().into()))
            }
            // A cache is known by the site that it belongs to.
            Fact::CacheName => {
                let host = &self.place.w.svc.site_hosts[self.place.site?];
                self.ex?.cached.then(|| Sample::Str(host.as_bytes().into()))
            }
            _ => self.ex.and_then(|ex| ex.fact(which)).or_else(|| self.place.fact(which)),
        }
    }
}

pub(crate) fn in_ms(time: std::time::Duration) -> Sample<'static> {
    Sample::Int(i64::try_from(time.as_millis()).unwrap_or(i64::MAX))
}
