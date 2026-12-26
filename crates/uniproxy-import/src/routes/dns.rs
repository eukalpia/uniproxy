//! Block `dns` from the `resolvers` that servers name. HAProxy picks a section per server; UniProxy
//! picks DNS servers per domain. So the most used section (by servers) becomes the main block, and
//! every other section becomes a zone for each host name that uses it. A name without `resolvers`
//! next to others is resolved by the system, as HAProxy does at start: a zone with `servers: system`.
//! A server that wants other addresses first than its block gives says so itself (`resolve`).

use crate::interp::{Ctx, HttpAction, Proxy, Server};
use crate::resolvers::ResolversDef;
use std::collections::HashMap;
use std::time::Duration;
use uniproxy_config::model::{Address, Distinct, Dns, DnsHold, IpFamily, IpNet, Resolver, Replicas, ServerResolve};

/// HAProxy `hold nx|refused|timeout|other`, по умолчанию 30s.
const HOLD_DEFAULT: Duration = Duration::from_secs(30);

/// HAProxy `hold valid` по умолчанию.
const VALID_DEFAULT: Duration = Duration::from_secs(10);

/// HAProxy `timeout resolve` по умолчанию.
const RESOLVE_DEFAULT: Duration = Duration::from_secs(1);

/// Одно имя из серверов бэкендов.
struct Host {
    name: String,
    /// Строка первого сервера с этим именем.
    line: usize,
    /// Секция `resolvers`; `None` — сервер без `resolvers`.
    section: Option<String>,
    /// `resolve-prefer` (по умолчанию ipv6, как в HAProxy) и `resolve-net` первого сервера с этим именем.
    prefer: IpFamily,
    net: Vec<IpNet>,
    /// Серверов с этим именем: по ним выбирается основной блок.
    servers: usize,
}

pub(super) fn build(proxies: &[Proxy], defs: &HashMap<String, ResolversDef>, acme_check: Option<usize>, cx: &mut Ctx<'_>) -> Dns {
    let dns = of_servers(proxies, defs, acme_check.is_some(), cx);
    match acme_check {
        Some(line) => with_acme_check(dns, defs, line, cx),
        None => dns,
    }
}

/// `challenge-ready dns` of ACME looks TXT records up at the `resolvers default` of HAProxy. The
/// main block of `dns` is what UniProxy asks, so it must be that section, or be free to become it.
fn with_acme_check(mut dns: Dns, defs: &HashMap<String, ResolversDef>, line: usize, cx: &mut Ctx<'_>) -> Dns {
    let Some(def) = defs.get("default").filter(|d| !d.nameservers.is_empty()) else {
        cx.diags.error(line, "acme: challenge-ready dns: нужна секция resolvers default с nameserver, у них ищется TXT-запись");
        return dns;
    };
    match &dns.main.servers {
        Some(servers) if servers.iter().ne(def.nameservers.iter().map(|n| &n.addr)) => cx.diags.warn(
            line,
            "acme: challenge-ready dns: TXT-запись ищется у серверов основного блока dns, а не у resolvers default",
        ),
        Some(_) => {}
        None => dns.main = block(def, dns.main.prefer, dns.main.networks.clone(), cx),
    }
    dns
}

fn of_servers(proxies: &[Proxy], defs: &HashMap<String, ResolversDef>, acme_check: bool, cx: &mut Ctx<'_>) -> Dns {
    let mut hosts: Vec<Host> = Vec::new();
    for p in proxies.iter().filter(|p| p.is_backend()) {
        for s in &p.servers {
            match &s.addr {
                Some(Address::Name { host, .. }) => {
                    let section = s.params.dns.resolvers.as_ref().map(|(n, _)| n.clone());
                    let prefer = s.params.dns.prefer.map_or(IpFamily::V6, |(f, _)| f);
                    let net = s.params.dns.net.as_ref().map_or_else(Vec::new, |(n, _)| n.clone());
                    add_server(&mut hosts, host.to_ascii_lowercase(), section, prefer, net, s.line, cx);
                }
                Some(Address::Ip(_)) => {
                    if let Some((name, line)) = &s.params.dns.resolvers {
                        cx.diags.warn(*line, "resolvers не действует: адрес сервера задан IP-адресом, имя не ищется");
                        if !defs.contains_key(name) {
                            cx.diags.error(*line, format!("resolvers \"{name}\" не найден"));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Секции, которые никто не назвал, в файле не переносятся.
    let used: Vec<&str> = hosts.iter().filter_map(|h| h.section.as_deref()).collect();
    for (name, def) in defs {
        if !used.contains(&name.as_str()) && !(acme_check && name == "default") {
            cx.diags.warn(def.line, format!("секция resolvers \"{name}\" не используется ни одним сервером: не переносится"));
        }
    }
    let mut known = true;
    for h in &hosts {
        if let Some(name) = &h.section
            && !defs.contains_key(name)
        {
            cx.diags.error(h.line, format!("resolvers \"{name}\" не найден"));
            known = false;
        }
    }
    if hosts.iter().all(|h| h.section.is_none()) || !known {
        // Keep `resolve-net` and `resolve-prefer` even when no server names a `resolvers` section.
        let zones = hosts
            .iter()
            .filter(|h| acme_check || !h.net.is_empty() || h.prefer != IpFamily::V6)
            .map(|h| (h.name.clone(), system(h.prefer, h.net.clone())))
            .collect();
        return Dns { zones, ..Dns::default() };
    }

    let Some(main) = main_section(&hosts) else {
        return Dns::default();
    };
    let main_hosts: Vec<&Host> = hosts.iter().filter(|h| h.section.as_deref() == Some(main.as_str())).collect();
    let Some(first) = main_hosts.first() else {
        return Dns::default();
    };
    let Some(main_def) = defs.get(&main) else {
        return Dns::default();
    };
    let mut dns = Dns {
        main: block(main_def, first.prefer, first.net.clone(), cx),
        zones: Vec::new(),
        ..Dns::default()
    };
    for h in hosts.iter().filter(|h| h.section.as_deref() != Some(main.as_str())) {
        let resolver = match h.section.as_ref().and_then(|n| defs.get(n)) {
            Some(def) => block(def, h.prefer, h.net.clone(), cx),
            None => system(h.prefer, h.net.clone()),
        };
        dns.zones.push((h.name.clone(), resolver));
    }
    dns
}

/// Одно имя — одна секция. Конфликт — ошибка на строке второго сервера.
fn add_server(
    hosts: &mut Vec<Host>,
    name: String,
    section: Option<String>,
    prefer: IpFamily,
    net: Vec<IpNet>,
    line: usize,
    cx: &mut Ctx<'_>,
) {
    let Some(h) = hosts.iter_mut().find(|h| h.name == name) else {
        hosts.push(Host { name, line, section, prefer, net, servers: 1 });
        return;
    };
    h.servers += 1;
    if h.section != section {
        cx.diags.error(
            line,
            format!("имя {name} задано и {}, и {}: UniProxy выбирает DNS-серверы по имени, одно имя — один набор", what(&h.section), what(&section)),
        );
    }
}

/// What `s`, one of `servers` of a backend, wants of its name and does not get from `dns`. Without
/// `resolvers` nothing does it in HAProxy either: the system is asked once, and its first address taken.
pub(super) fn wish(s: &Server, servers: &[&Server], dns: &Dns) -> Option<Box<ServerResolve>> {
    let of = |s: &Server| match (&s.addr, &s.params.dns.resolvers) {
        (Some(Address::Name { host, .. }), Some(_)) => Some(host.to_ascii_lowercase()),
        _ => None,
    };
    let host = of(s)?;
    let below = |zone: &str| host.strip_suffix(zone).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
    let block = dns.zones.iter().filter(|(zone, _)| below(zone)).max_by_key(|(zone, _)| zone.len()).map_or(&dns.main, |(_, r)| r);
    let said = &s.params.dns;
    let prefer = said.prefer.map_or(IpFamily::V6, |(f, _)| f);
    let networks = said.net.as_ref().map_or_else(Vec::new, |(n, _)| n.clone());
    // The records of an SRV name, and the addresses of one that stands for several servers, are different ones.
    let alone = s.replicas != Replicas::One || servers.iter().filter(|other| of(other).as_ref() == Some(&host)).count() < 2;
    let wish = ServerResolve {
        prefer: (prefer != block.prefer).then_some(prefer),
        networks: (networks != block.networks).then_some(networks),
        ignore_weight: said.ignore_weight && matches!(s.replicas, Replicas::Records(_)),
        distinct: match said.may_share {
            _ if alone => Distinct::No,
            true => Distinct::Prefer,
            false => Distinct::Always,
        },
        apart: Vec::new(),
    };
    (wish != ServerResolve::default()).then(|| Box::new(wish))
}

fn what(section: &Option<String>) -> String {
    match section {
        Some(n) => format!("с resolvers {n}"),
        None => "без resolvers".to_string(),
    }
}

/// Секция с наибольшим числом серверов; при равенстве та, что раньше в файле.
fn main_section(hosts: &[Host]) -> Option<String> {
    let mut best: Option<(&str, usize)> = None;
    for h in hosts {
        let Some(name) = h.section.as_deref() else { continue };
        let total: usize = hosts.iter().filter(|x| x.section.as_deref() == Some(name)).map(|x| x.servers).sum();
        if best.is_none_or(|(_, n)| total > n) {
            best = Some((name, total));
        }
    }
    best.map(|(name, _)| name.to_string())
}

/// The sections that `do-resolve` rules name: each becomes an entry of the `resolvers` block. Its
/// servers are the nameservers of the section; without them `do-resolve` has nobody to ask.
pub(super) fn named(proxies: &[Proxy], defs: &HashMap<String, ResolversDef>, cx: &mut Ctx<'_>) -> Vec<(String, Resolver)> {
    let mut out: Vec<(String, Resolver)> = Vec::new();
    let http_texts = proxies.iter().flat_map(|p| p.http_rules.iter()).filter_map(|rule| match &rule.action {
        HttpAction::Verbatim { response: false, text } => Some((text.as_str(), rule.line)),
        _ => None,
    });
    let tcp_texts = proxies.iter().flat_map(|p| p.tcp_rules.iter()).map(|rule| {
        let rest = rule
            .text
            .split_once(char::is_whitespace)
            .map_or(rule.text.as_str(), |(_, tail)| tail.trim_start());
        (rest, rule.line)
    });
    for (text, line) in http_texts.chain(tcp_texts) {
        let Some(name) = do_resolve_name(text) else { continue };
        if out.iter().any(|(n, _)| n == name) {
            continue;
        }
        match defs.get(name) {
            Some(def) if def.nameservers.is_empty() => {
                cx.diags.error(def.line, format!("resolvers \"{name}\": do-resolve спрашивает только nameserver, а их нет"));
            }
            Some(def) => out.push((name.to_string(), block(def, IpFamily::V4, Vec::new(), cx))),
            None => cx.diags.error(line, format!("resolvers \"{name}\" не найден")),
        }
    }
    out
}

/// The section name of `do-resolve(<var>,<resolvers>[,...]) <expr>`.
fn do_resolve_name(text: &str) -> Option<&str> {
    let inner = text.strip_prefix("do-resolve(")?.split(')').next()?;
    inner.split(',').nth(1)
}

/// Блок из секции. Всё записано явно: зоны не должны унаследовать чужие значения.
fn block(def: &ResolversDef, prefer: IpFamily, networks: Vec<IpNet>, cx: &mut Ctx<'_>) -> Resolver {
    let servers = if def.nameservers.is_empty() {
        if def.resolv_conf.is_none() {
            cx.diags.warn(def.line, "в секции resolvers нет nameserver: UniProxy спрашивает систему");
        }
        None
    } else {
        if let Some(line) = def.resolv_conf {
            cx.diags.warn(line, "parse-resolv-conf вместе с nameserver не переносится: берутся только nameserver");
        }
        Some(def.nameservers.iter().map(|n| n.addr).collect())
    };
    let ms = |v: Option<(u64, usize)>, default: Duration| v.map_or(default, |(ms, _)| Duration::from_millis(ms));
    let hold = &def.hold;
    let defaults = Resolver::default();
    Resolver {
        servers,
        every: ms(def.resolve, RESOLVE_DEFAULT),
        timeout: ms(def.retry, defaults.timeout),
        attempts: def.retries.map_or(defaults.attempts, |(n, _)| n),
        prefer,
        networks,
        packet_size: def.payload.map_or(defaults.packet_size, |(n, _)| n),
        hold: DnsHold {
            nx: Some(ms(hold.nx, HOLD_DEFAULT)),
            refused: Some(ms(hold.refused, HOLD_DEFAULT)),
            timeout: Some(ms(hold.timeout, HOLD_DEFAULT)),
            other: Some(ms(hold.other, HOLD_DEFAULT)),
            obsolete: ms(hold.obsolete, Duration::ZERO),
            valid: ms(hold.valid, VALID_DEFAULT),
        },
    }
}

/// Имя без `resolvers` рядом с другими: средства системы, как при запуске у HAProxy.
fn system(prefer: IpFamily, networks: Vec<IpNet>) -> Resolver {
    Resolver { servers: None, prefer, networks, ..Resolver::default() }
}
