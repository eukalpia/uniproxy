//! The frontends: plain HTTP and HTTPS on the main addresses, which share the sites that have no
//! address of their own, and each of `listen.more`, which has its own.
//!
//! A connection belongs to one of them from its first moment to its last ([`FrontId`]), whatever is
//! said on it later. So the sites that a request can reach are those of the address that it has come
//! to: its host is looked up among them alone ([`FrontId::scope`]).

use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::Config;
use uniproxy_config::model::{ListenOptions, MoreListen, NamedText, RuleText, Site};
use uniproxy_core::front_rules::FrontRules;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::stick::Shared;
use uniproxy_route::Scope;
use uniproxy_rules::spoe::SpoeRegistry;

use crate::front::Front;

/// Which frontend: its place among those of the process, which is also that of its counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrontId(u16);

impl FrontId {
    /// `listen.http`.
    pub const HTTP: FrontId = FrontId(0);
    /// `listen.https` and `listen.http3`.
    pub const HTTPS: FrontId = FrontId(1);

    /// The `i`-th of `listen.more`.
    pub fn more(i: usize) -> FrontId {
        FrontId(u16::try_from(i + 2).expect("the build has refused so many addresses"))
    }

    pub(crate) fn index(self) -> usize {
        self.0.into()
    }

    /// Where the hosts of its requests are looked up.
    pub(crate) fn scope(self) -> Scope {
        self.0.checked_sub(2).map_or(Scope::MAIN, |i| Scope::more(i.into()))
    }
}

/// So many addresses fit [`FrontId`], with room.
const MOST: usize = 10_000;

/// What the clients of one frontend have in common.
pub(crate) struct Frontend {
    pub gate: Arc<Gate>,
    pub counters: uniproxy_stats::FrontendId,
    /// What its `bind` line says of itself: its number and its name (`so_id`, `so_name`).
    pub id: u32,
    pub name: Option<String>,
    /// The rules on clients before their first request.
    pub rules: Option<Arc<Front>>,
    /// The crt-list lines: what a client for a name must show (see `admission`).
    pub crt: Option<Arc<uniproxy_tls::CrtShared>>,
}

/// What the frontends are called in the statistics, the log and the rules, in their order.
pub(crate) fn names(config: &Config) -> impl Iterator<Item = &str> {
    ["http", "https"].into_iter().chain(config.listen.more.iter().map(|l| l.name.as_str()))
}

/// The options of each, in the same order, and whether its clients speak TLS.
fn options(config: &Config) -> impl Iterator<Item = (&ListenOptions, bool)> {
    let l = &config.listen;
    [(&l.http_opts, false), (&l.https_opts, true)].into_iter().chain(l.more.iter().map(|m| (&m.opts, m.tls)))
}

/// Their gates.
pub(crate) fn gates(config: &Config) -> Vec<Arc<Gate>> {
    let global = Global::of(&config.limits);
    let gate = |(name, (o, tls)): (&str, (&ListenOptions, bool))| {
        let limits = uniproxy_core::gate::Frontend {
            max_connections: o.max_connections.unwrap_or(config.limits.max_connections),
            max_per_second: o.max_connections_per_second.unwrap_or(0),
            tls,
        };
        Gate::of(name, limits, global.clone())
    };
    names(config).zip(options(config)).map(gate).collect()
}

/// All of them. `counters`: in their order.
pub(crate) fn build(config: &Config, counters: &[uniproxy_stats::FrontendId], rules: Vec<Option<Arc<Front>>>) -> Vec<Frontend> {
    let parts = gates(config).into_iter().zip(options(config)).zip(counters).zip(rules);
    parts.map(|(((gate, (o, _)), &counters), rules)| Frontend { gate, counters, id: o.names.id, name: o.names.name.clone(), rules, crt: None }).collect()
}

/// The rules of each frontend on its clients. The main ones share those of `listen`.
pub(crate) fn rules(config: &Config, acls: &AclSet, stick: Option<&Shared>, spoe: &SpoeRegistry, errors: &mut Vec<String>) -> Vec<Option<Arc<Front>>> {
    let mut compile = |own: &[NamedText], tcp_request: &[RuleText], quic_initial: &[RuleText]| {
        let mut rules = match FrontRules::compile(own, tcp_request, quic_initial, acls.clone()) {
            Ok(rules) => rules?,
            Err(e) => {
                errors.push(e);
                return None;
            }
        };
        if let Err(e) = rules.bind_spoe(spoe) {
            errors.push(e);
        }
        Some(Arc::new(Front { rules, stick: stick.cloned() }))
    };
    let l = &config.listen;
    let main = compile(&l.acls, &l.tcp_request, &l.quic_initial);
    let more: Vec<_> = l.more.iter().map(|m| compile(&m.acls, &m.tcp_request, &[])).collect();
    [main.clone(), main].into_iter().chain(more).collect()
}

/// The sum of the connections that the frontends of `site` may have: HAProxy's automatic `fullconn` of its
/// backends is 10 % of it.
pub(crate) fn connections_to(config: &Config, site: &Site) -> u64 {
    let l = &config.listen;
    let of = |o: &ListenOptions| u64::from(o.max_connections.unwrap_or(config.limits.max_connections));
    match l.of_site(site) {
        Some(MoreListen { opts, .. }) => of(opts),
        None => [(&l.http, &l.http_opts), (&l.https, &l.https_opts)].into_iter().filter(|(address, _)| address.is_some()).map(|(_, o)| of(o)).sum(),
    }
}

/// Whether there are more addresses than the process can tell apart.
pub(crate) fn check_number(config: &Config) -> Result<(), String> {
    match config.listen.more.len() {
        n if n > MOST => Err(format!("listen.more: {n} адресов, а бывает не больше {MOST}")),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_main_addresses_share_their_sites_and_no_other_does() {
        assert_eq!((FrontId::HTTP.scope(), FrontId::HTTPS.scope()), (Scope::MAIN, Scope::MAIN));
        for i in [0, 1, 7, MOST] {
            assert_eq!((FrontId::more(i).scope(), FrontId::more(i).index()), (Scope::more(i), i + 2));
        }
    }
}
