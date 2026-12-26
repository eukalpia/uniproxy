//! Block `dns`. Every resolver is written in full, so a zone never takes a value from the main
//! block by accident; `servers: system` is the system's resolver.

use super::quote;
use crate::time::format_ms;
use std::fmt::Write;
use std::time::Duration;
use uniproxy_config::model::{AcceptFamily, DnsHold, IpFamily, IpNet, Resolver};

pub(super) fn dns(out: &mut String, d: &uniproxy_config::model::Dns) {
    let _ = writeln!(out, "dns:");
    resolver(out, "  ", &d.main);
    match d.accept {
        AcceptFamily::Both => {}
        AcceptFamily::Ipv4 => out.push_str("  accept: ipv4\n"),
        AcceptFamily::Ipv6 => out.push_str("  accept: ipv6\n"),
        AcceptFamily::Auto => out.push_str("  accept: auto\n"),
    }
    if !d.zones.is_empty() {
        let _ = writeln!(out, "  zones:");
        for (name, r) in &d.zones {
            let _ = writeln!(out, "    {}:", quote(name));
            resolver(out, "      ", r);
        }
    }
}

/// Block `resolvers`: the sections that `do-resolve` names, each with its servers and hold valid.
pub(super) fn resolvers(out: &mut String, named: &[(String, Resolver)]) {
    let _ = writeln!(out, "resolvers:");
    for (name, r) in named {
        let _ = writeln!(out, "  {}:", quote(name));
        resolver(out, "    ", r);
    }
}

fn resolver(out: &mut String, indent: &str, r: &Resolver) {
    let servers = match &r.servers {
        None => quote("system"),
        Some(list) => format!("[{}]", list.iter().map(|a| quote(&a.to_string())).collect::<Vec<_>>().join(", ")),
    };
    let _ = writeln!(out, "{indent}servers: {servers}");
    let _ = writeln!(out, "{indent}every: {}", ms(r.every));
    let _ = writeln!(out, "{indent}timeout: {}", ms(r.timeout));
    let _ = writeln!(out, "{indent}attempts: {}", r.attempts);
    let _ = writeln!(out, "{indent}prefer: {}", family(r.prefer));
    if !r.networks.is_empty() {
        let _ = writeln!(out, "{indent}networks: {}", networks(&r.networks));
    }
    let _ = writeln!(out, "{indent}packet_size: {}", r.packet_size);
    let _ = writeln!(out, "{indent}hold: {}", hold(&r.hold));
}

pub(super) fn family(f: IpFamily) -> &'static str {
    match f {
        IpFamily::V4 => "ipv4",
        IpFamily::V6 => "ipv6",
    }
}

pub(super) fn networks(list: &[IpNet]) -> String {
    let text = |n: &IpNet| {
        let (addr, prefix) = n.parts();
        quote(&format!("{addr}/{prefix}"))
    };
    format!("[{}]", list.iter().map(text).collect::<Vec<_>>().join(", "))
}

fn hold(h: &DnsHold) -> String {
    let period = |d: Option<Duration>| d.map_or_else(|| quote("forever"), ms);
    let mut s = format!(
        "{{nx: {}, refused: {}, timeout: {}, other: {}",
        period(h.nx),
        period(h.refused),
        period(h.timeout),
        period(h.other)
    );
    if !h.obsolete.is_zero() {
        let _ = write!(s, ", obsolete: {}", ms(h.obsolete));
    }
    if h.valid != Duration::from_secs(10) {
        let _ = write!(s, ", valid: {}", ms(h.valid));
    }
    s.push('}');
    s
}

fn ms(d: Duration) -> String {
    quote(&format_ms(d.as_millis() as u64))
}
