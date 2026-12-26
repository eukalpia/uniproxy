//! Sections `peers NAME` (HAProxy `peers`): the stick tables that machines keep the same. Members
//! are `peer` (or `server`) lines. `bind` is the address this machine listens on, and the global
//! `localpeer` says which member this machine is. A member without an address is this machine,
//! and it listens on `bind`. `shards N` and a member's `shard K` divide the entries among members.

use uniproxy_config::model::{Address, PeerDef, PeersDef, PeersTls, StickTableDef};
use uniproxy_config::value;

use crate::bases;
use crate::certstore::{self, Stores};
use crate::diag::Diags;
use crate::interp::{Ctx, GlobalOpts};
use crate::interp::email_alert::valid_name;
use crate::lexer::Word;
use crate::sections::{Directive, Kind, Section};

/// The TLS of a `bind` line of a peers section: `ssl crt FILE ca-file FILE verify required`.
#[derive(Debug, Clone)]
struct BindTls {
    /// The `crt` file: HAProxy reads the certificate and the key from it.
    crt: String,
    ca: String,
    line: usize,
}

/// A member as the lines give it: name, address (none for this machine), line, shard.
type Member = (String, Option<Address>, usize, u32);

/// The `peers` sections, in order. A section whose members cannot be used is an error: its
/// stick tables would have no one to talk to.
pub fn build(sections: &[Section], stores: &Stores, globals: &GlobalOpts, cx: &mut Ctx<'_>) -> Vec<PeersDef> {
    let path_bases = bases::of(globals);
    let localpeer = localpeer(sections);
    let mut out: Vec<PeersDef> = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Peers) {
        let Some(name) = s.name.clone() else {
            cx.diags.error(s.line, "секция peers без имени");
            continue;
        };
        if !valid_name(&name) {
            cx.diags.error(s.line, format!("неверное имя секции peers \"{name}\""));
            continue;
        }
        if is_disabled(s) {
            cx.diags.warn(s.line, format!("peers \"{name}\": секция помечена disabled: пропущена, её таблицы остаются только у этой машины"));
            continue;
        }
        let mut members: Vec<Member> = Vec::new();
        let mut bind: Option<(Address, usize)> = None;
        let mut bind_tls: Option<BindTls> = None;
        let mut shards: u32 = 0;
        let mut ok = true;
        for d in &s.body {
            ok &= directive(d, &mut members, &mut bind, &mut bind_tls, &mut shards, cx.diags);
        }
        if out.iter().any(|p| p.name == name) {
            cx.diags.error(s.line, format!("секция peers \"{name}\" уже объявлена"));
            continue;
        }
        if !ok {
            continue;
        }
        if localpeer.is_none() {
            cx.diags.warn(s.line, format!("peers \"{name}\": нет localpeer в global, UniProxy считает себя членом с именем хоста; проверьте имена"));
        }
        let mut defs = Vec::new();
        for (member, addr, line, shard) in members {
            let is_local = localpeer.as_deref() == Some(member.as_str());
            let address = match (addr, is_local, &bind) {
                (Some(a), _, _) => a,
                (None, true, Some((b, _))) => b.clone(),
                (None, true, None) => {
                    cx.diags.error(line, format!("peers \"{name}\": члену \"{member}\" нужен адрес или строка bind"));
                    ok = false;
                    continue;
                }
                (None, false, _) => {
                    cx.diags.error(line, format!("peers \"{name}\": члену \"{member}\" нужен адрес ip:port"));
                    ok = false;
                    continue;
                }
            };
            if shard > shards {
                cx.diags.error(line, format!("peers \"{name}\": shard {shard} члена \"{member}\" больше shards {shards}"));
                ok = false;
                continue;
            }
            if defs.iter().any(|m: &PeerDef| m.name == member) {
                cx.diags.error(line, format!("peers \"{name}\": член \"{member}\" уже есть"));
                ok = false;
                continue;
            }
            defs.push(PeerDef { name: member, address, shard, file: String::new(), line });
        }
        if let Some(l) = localpeer.as_ref().filter(|l| !defs.is_empty() && !defs.iter().any(|m| m.name == **l)) {
            let line = bind.as_ref().map_or(s.line, |(_, line)| *line);
            cx.diags.error(line, format!("peers \"{name}\": члена \"{l}\" (localpeer) нет, эта машина не знала бы своего адреса"));
            ok = false;
        }
        if defs.is_empty() {
            cx.diags.error(s.line, format!("секция peers \"{name}\" без членов"));
            ok = false;
        }
        let tls = match bind_tls {
            Some(t) => {
                // HAProxy checks no name of the peer in its certificate. A certificate that the CA signed
                // is enough there; here it is enough too, and the warning says what the strict way is.
                cx.diags.warn(
                    t.line,
                    format!(
                        "peers \"{name}\": HAProxy не проверяет имя члена в сертификате, записано any_name: true. Строже: отдельный сертификат для каждого члена с его именем (DNS-имя в SAN или CN) и без any_name; тогда член называется в рукопожатии именем своего сертификата"
                    ),
                );
                let ca = bases::join(path_bases.ca.as_deref(), &t.ca);
                if ca == "@system-ca" {
                    cx.diags.warn(
                        t.line,
                        format!("peers \"{name}\": ca-file @system-ca принимает любой сертификат члена, подписанный CA системы; так делает и HAProxy"),
                    );
                }
                match certstore::resolve(stores, path_bases.crt.as_deref(), globals.key_del_ext, &t.crt, t.line, cx) {
                    Some((cert, key)) => {
                        let key = key.unwrap_or_else(|| cert.clone());
                        Some(PeersTls { cert: cert.into(), key: key.into(), ca: ca.into(), any_name: true })
                    }
                    None => {
                        ok = false;
                        None
                    }
                }
            }
            None => None,
        };
        if ok {
            out.push(PeersDef { name, localpeer: localpeer.clone(), members: defs, allow: Vec::new(), shards, tls, file: String::new(), line: s.line });
        }
    }
    out
}

/// Whether the section is switched off: the last of its `disabled` and `enabled` lines counts.
fn is_disabled(s: &Section) -> bool {
    let last = s.body.iter().rev().filter_map(|d| d.words.first()).find(|w| w.text == "disabled" || w.text == "enabled");
    last.is_some_and(|w| w.text == "disabled")
}

/// The stick tables of a section that is switched off are not synchronized with anyone.
pub fn unsync(sections: &[Section], tables: &mut [StickTableDef]) {
    let off = |name: &str| sections.iter().any(|s| s.kind == Kind::Peers && s.name.as_deref() == Some(name) && is_disabled(s));
    for t in tables {
        if t.peers.as_ref().is_some_and(|r| off(&r.name)) {
            t.peers = None;
            t.recv_only = false;
        }
    }
}

/// The name in the global `localpeer` line, if there is one.
fn localpeer(sections: &[Section]) -> Option<String> {
    sections
        .iter()
        .filter(|s| s.kind == Kind::Global)
        .flat_map(|s| &s.body)
        .find(|d| d.words.first().is_some_and(|w| w.text == "localpeer"))
        .and_then(|d| d.words.get(1))
        .map(|w| w.text.clone())
}

/// One line of a `peers` section. Returns false when it is an error.
fn directive(d: &Directive, members: &mut Vec<Member>, bind: &mut Option<(Address, usize)>, bind_tls: &mut Option<BindTls>, shards: &mut u32, diags: &mut Diags) -> bool {
    let kw = d.words[0].text.as_str();
    let args = &d.words[1..];
    match (kw, args) {
        ("peer" | "server", [name]) => {
            members.push((name.text.clone(), None, d.line, 0));
            true
        }
        ("peer" | "server", [name, addr]) => member(d, name.text.as_str(), addr.text.as_str(), 0, members, diags),
        ("peer" | "server", [name, addr, shard_kw, n]) if shard_kw.text == "shard" => match n.text.parse::<u32>() {
            Ok(sh) if sh >= 1 => member(d, name.text.as_str(), addr.text.as_str(), sh, members, diags),
            _ => {
                diags.error(d.line, format!("peer {}: shard \"{}\": нужен номер от 1", name.text, n.text));
                false
            }
        },
        ("peer" | "server", _) => {
            diags.error(d.line, format!("{kw}: нужны имя члена и адрес; из параметров переносится только shard"));
            false
        }
        ("shards", [n]) => match n.text.parse::<u32>() {
            Ok(v) if (1..=256).contains(&v) => {
                *shards = v;
                true
            }
            _ => {
                diags.error(d.line, format!("shards: \"{}\": нужно число от 1 до 256", n.text));
                false
            }
        },
        ("bind", [addr, opts @ ..]) => match parse(&addr.text) {
            Ok(a) if bind.is_none() => match bind_options(d, opts, diags) {
                Some(tls) => {
                    *bind = Some((a, d.line));
                    *bind_tls = tls;
                    true
                }
                None => false,
            },
            Ok(_) => {
                diags.error(d.line, "bind: в секции peers нужна одна строка bind");
                false
            }
            Err(e) => {
                diags.error(d.line, format!("bind: {e}"));
                false
            }
        },
        ("table", _) => {
            diags.error(d.line, "table в секции peers не переносится: укажите peers в stick-table, которая синхронизируется");
            false
        }
        ("disabled" | "enabled", _) => true,
        ("default-server" | "default-bind" | "log", _) => {
            diags.error(d.line, format!("{kw} в секции peers не переносится"));
            false
        }
        _ => {
            diags.error(d.line, format!("директива \"{kw}\" в секции peers не поддерживается"));
            false
        }
    }
}

/// The options of a `bind` line after its address. `Some(None)`: plain. `Some(Some(_))`: TLS with
/// client certificates, which is all UniProxy takes. `None`: an error, reported here.
fn bind_options(d: &Directive, opts: &[Word], diags: &mut Diags) -> Option<Option<BindTls>> {
    let (mut ssl, mut crt, mut ca, mut verify, mut ok) = (false, None, None, None, true);
    let mut it = opts.iter();
    while let Some(w) = it.next() {
        match w.text.as_str() {
            "ssl" => ssl = true,
            "crt" | "ca-file" | "verify" => {
                let Some(v) = it.next() else {
                    diags.error(d.line, format!("bind: {} требует значение", w.text));
                    return None;
                };
                match w.text.as_str() {
                    "crt" => crt = Some(v.text.clone()),
                    "ca-file" => ca = Some(v.text.clone()),
                    _ => verify = Some(v.text.clone()),
                }
            }
            other => {
                diags.error(d.line, format!("bind: параметр \"{other}\" в секции peers не переносится"));
                ok = false;
            }
        }
    }
    if !ok {
        return None;
    }
    if !ssl {
        if crt.is_some() || ca.is_some() || verify.is_some() {
            diags.error(d.line, "bind: crt, ca-file и verify без ssl не действуют");
            return None;
        }
        return Some(None);
    }
    let Some(crt) = crt else {
        diags.error(d.line, "bind ssl: нужен crt FILE: сертификат и ключ члена");
        return None;
    };
    let Some(ca) = ca else {
        diags.error(d.line, "bind ssl: нужен ca-file FILE: CA, которым подписаны сертификаты членов");
        return None;
    };
    if verify.as_deref() != Some("required") {
        diags.error(d.line, "bind ssl: нужен verify required: UniProxy требует сертификат от каждого члена");
        return None;
    }
    Some(Some(BindTls { crt, ca, line: d.line }))
}

/// A member line with an address.
fn member(d: &Directive, name: &str, addr: &str, shard: u32, members: &mut Vec<Member>, diags: &mut Diags) -> bool {
    match parse(addr) {
        Ok(a) => {
            members.push((name.to_string(), Some(a), d.line, shard));
            true
        }
        Err(e) => {
            diags.error(d.line, format!("peer {name}: {e}"));
            false
        }
    }
}

/// An address of a member or of `bind`: an IP address with a port, `:port` for every address, or a
/// host name with a port.
fn parse(text: &str) -> Result<Address, String> {
    match value::parse_address(text) {
        Ok(a @ (Address::Ip(_) | Address::Any { .. } | Address::Name { .. })) => Ok(a),
        Ok(_) => Err(format!("адрес \"{text}\" должен быть IP:порт или имя:порт")),
        Err(e) => Err(e.message),
    }
}
