//! `vrrp`: адреса, которые делят несколько машин.

use std::net::IpAddr;
use std::time::Duration;

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::Node;
use crate::value::{self, ValueError};

use super::util::{block, bool_value, fields, get, parse_count, plain_typed, required, string_list, typed, valid_ident};

const KEYS: &[&str] = &["interface", "id", "priority", "addresses", "every", "preempt", "preempt_delay", "peers", "down_after"];

/// Every id once for each family on one interface.
const MAX_SECTIONS: usize = 255;
/// All of them must fit into one packet.
const MAX_ADDRESSES: usize = 64;
const MAX_PEERS: usize = 32;
const MAX_DELAY: Duration = Duration::from_secs(3600);

const DEFAULT_PRIORITY: u8 = 100;
const DEFAULT_EVERY: Duration = Duration::from_secs(1);
const DEFAULT_DOWN_AFTER: Duration = Duration::from_secs(3);

/// `vrrp: { <имя>: { interface, id, addresses, ... } }`, в порядке файла.
pub(super) fn decode_vrrp(d: &mut Diags, node: &Node) -> Vec<VrrpDef> {
    let Some(sections) = block(d, node) else { return Vec::new() };
    if sections.len() > MAX_SECTIONS {
        d.err(node.pos, format!("больше {MAX_SECTIONS} секций vrrp"), None);
        return Vec::new();
    }
    let mut out: Vec<VrrpDef> = Vec::new();
    // Where the id of each section stands, and each address.
    let mut ids: Vec<Pos> = Vec::new();
    let mut addresses: Vec<(IpAddr, Pos)> = Vec::new();
    for s in sections {
        if !valid_ident(&s.key) {
            d.err(s.key_pos, format!("неверное имя секции vrrp \"{}\"", s.key), Some("буквы, цифры, _ - . (до 64)".into()));
            continue;
        }
        let Some((def, id, places)) = decode_section(d, &s.key, &s.value) else { continue };
        if let Some(i) = out.iter().position(|o| (o.id, &o.interface, o.is_v6()) == (def.id, &def.interface, def.is_v6())) {
            d.err(id, format!("id {} на интерфейсе {} уже занят секцией \"{}\"", def.id, def.interface, out[i].name), Some(first_at(ids[i])));
        }
        for (a, pos) in def.addresses.iter().zip(places) {
            match addresses.iter().find(|(ip, _)| *ip == a.addr) {
                Some((ip, first)) => d.err(pos, format!("адрес {ip} уже есть в vrrp"), Some(first_at(*first))),
                None => addresses.push((a.addr, pos)),
            }
        }
        ids.push(id);
        out.push(def);
    }
    out
}

/// A section, and where its id and its addresses stand.
fn decode_section(d: &mut Diags, name: &str, node: &Node) -> Option<(VrrpDef, Pos, Vec<Pos>)> {
    let f = fields(d, node, KEYS)?;
    let interface = required(d, f, node.pos, "interface").and_then(|n| typed(d, n, parse_interface));
    let id_node = required(d, f, node.pos, "id");
    let id = id_node.and_then(|n| plain_typed(d, n, "ожидалось целое число", |t| parse_byte(t, "id")));
    let addresses = required(d, f, node.pos, "addresses").and_then(|n| decode_addresses(d, n));
    let priority = match get(f, "priority") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", |t| parse_byte(t, "priority")),
        None => Some(DEFAULT_PRIORITY),
    };
    let mut time = |key: &str, default: Duration, parse: fn(&str) -> Result<Duration, ValueError>| match get(f, key) {
        Some(e) => typed(d, &e.value, parse),
        None => Some(default),
    };
    let every = time("every", DEFAULT_EVERY, parse_every);
    let preempt_delay = time("preempt_delay", Duration::ZERO, parse_delay);
    let down_after = time("down_after", DEFAULT_DOWN_AFTER, parse_delay);
    let preempt = match get(f, "preempt") {
        Some(e) => bool_value(d, &e.value),
        None => Some(true),
    };
    if let (Some(false), Some(e)) = (preempt, get(f, "preempt_delay")) {
        d.err(e.key_pos, "preempt_delay не действует вместе с preempt: false", Some("уберите одно из двух".into()));
    }
    if let (Some(false), Some(255), Some(e)) = (preempt, priority, get(f, "preempt")) {
        d.err(e.value.pos, "preempt: false не действует с priority: 255: такая машина забирает адреса всегда", Some("возьмите priority до 254".into()));
    }
    let peers = match get(f, "peers") {
        Some(e) => decode_peers(d, &e.value, addresses.as_deref()),
        None => Some(Vec::new()),
    };
    let mut addresses = addresses?;
    // The first one of IPv6 in a packet is to be link-local.
    addresses.sort_by_key(|(a, _)| matches!(a.addr, IpAddr::V6(ip) if !ip.is_unicast_link_local()));
    let (addresses, places) = addresses.into_iter().unzip();
    let def = VrrpDef {
        name: name.to_string(),
        interface: interface?,
        id: id?,
        priority: priority?,
        addresses,
        every: every?,
        preempt: preempt?,
        preempt_delay: preempt_delay?,
        peers: peers?,
        down_after: down_after?,
    };
    Some((def, id_node?.pos, places))
}

fn error(message: String, hint: &str) -> ValueError {
    ValueError { message, hint: (!hint.is_empty()).then(|| hint.to_string()) }
}

fn parse_byte(text: &str, name: &str) -> Result<u8, ValueError> {
    let n = parse_count(text)?;
    u8::try_from(n).ok().filter(|n| *n > 0).ok_or_else(|| error(format!("{name}: от 1 до 255"), ""))
}

fn parse_interface(text: &str) -> Result<String, ValueError> {
    let ok = (1..=15).contains(&text.len()) && text != "." && text != ".." && !text.bytes().any(|b| b == b'/' || b == b':' || b <= b' ' || b >= 0x7f);
    if ok { Ok(text.to_string()) } else { Err(error(format!("неверное имя интерфейса \"{text}\""), "до 15 символов, например eth0")) }
}

/// The protocol has 12 bits for hundredths of a second.
fn parse_every(text: &str) -> Result<Duration, ValueError> {
    let time = value::parse_duration(text)?;
    let fits = (Duration::from_millis(10)..=Duration::from_millis(40_950)).contains(&time) && time.subsec_millis().is_multiple_of(10);
    if fits { Ok(time) } else { Err(error(format!("every: \"{text}\" не передать по протоколу"), "от 10ms до 40950ms, шаг 10ms")) }
}

fn parse_delay(text: &str) -> Result<Duration, ValueError> {
    let time = value::parse_duration(text)?;
    if time <= MAX_DELAY { Ok(time) } else { Err(error(format!("\"{text}\" слишком долго"), "не больше 1h")) }
}

/// `["10.0.0.100/24"]`; without a length the address stands for itself alone.
fn decode_addresses(d: &mut Diags, node: &Node) -> Option<Vec<(Net, Pos)>> {
    let items = string_list(d, node, "addresses")?;
    if items.len() > MAX_ADDRESSES {
        d.err(node.pos, format!("больше {MAX_ADDRESSES} адресов в одной секции vrrp"), Some("разделите их на секции".into()));
        return None;
    }
    let mut out: Vec<(Net, Pos)> = Vec::with_capacity(items.len());
    let mut ok = true;
    for (text, pos) in items {
        let Some(net) = parse_shared(&text) else {
            d.err(pos, format!("addresses: \"{text}\" не адрес, который может быть у машины"), Some("например 10.0.0.100/24 или 2001:db8::100/64".into()));
            ok = false;
            continue;
        };
        if out.first().is_some_and(|(first, _)| first.addr.is_ipv6() != net.addr.is_ipv6()) {
            d.err(pos, "в одной секции vrrp адреса одного вида: либо IPv4, либо IPv6", Some("для второго вида сделайте ещё одну секцию, id может быть тем же".into()));
            ok = false;
            continue;
        }
        out.push((net, pos));
    }
    ok.then_some(out)
}

fn parse_shared(text: &str) -> Option<Net> {
    let (ip, prefix) = match text.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (text, None),
    };
    let addr = parse_machine(ip)?;
    let most = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().ok().filter(|n| (1..=most).contains(n) && p.bytes().all(|b| b.is_ascii_digit()))?,
        None => most,
    };
    Some(Net { addr, prefix })
}

/// An address that a machine can have in a network.
fn parse_machine(text: &str) -> Option<IpAddr> {
    let ip: IpAddr = text.parse().ok()?;
    let special = ip.is_unspecified() || ip.is_loopback() || ip.is_multicast();
    let special = special || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast()) || matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some());
    (!special).then_some(ip)
}

fn decode_peers(d: &mut Diags, node: &Node, addresses: Option<&[(Net, Pos)]>) -> Option<Vec<IpAddr>> {
    let items = string_list(d, node, "peers")?;
    if items.len() > MAX_PEERS {
        d.err(node.pos, format!("больше {MAX_PEERS} машин в peers"), None);
        return None;
    }
    let shared = addresses.unwrap_or(&[]);
    let mut out: Vec<IpAddr> = Vec::with_capacity(items.len());
    let mut ok = true;
    for (text, pos) in items {
        let mut refuse = |message: String, hint: &str| {
            d.err(pos, message, (!hint.is_empty()).then(|| hint.to_string()));
            ok = false;
        };
        match parse_machine(&text) {
            None => refuse(format!("peers: \"{text}\" не адрес машины"), "собственный адрес другой машины, например 10.0.0.2"),
            Some(ip) if shared.first().is_some_and(|(a, _)| a.addr.is_ipv6() != ip.is_ipv6()) => refuse(format!("peers: {ip} и addresses разного вида"), "либо IPv4, либо IPv6"),
            Some(ip) if shared.iter().any(|(a, _)| a.addr == ip) => refuse(format!("peers: {ip} — общий адрес, а нужен собственный адрес другой машины"), ""),
            Some(ip) if out.contains(&ip) => refuse(format!("peers: {ip} указан дважды"), ""),
            // The machines speak from these, and listen to nobody else.
            Some(IpAddr::V6(ip)) if !ip.is_unicast_link_local() => {
                refuse(format!("peers: {ip}: машины говорят со своих адресов link-local, и другую не услышат"), "адрес fe80::… этой машины на том же интерфейсе (ip -6 addr)")
            }
            Some(ip) => out.push(ip),
        }
    }
    ok.then_some(out)
}
