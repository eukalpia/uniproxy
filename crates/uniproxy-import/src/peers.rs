//! Sections `peers NAME` (HAProxy `peers`): the stick tables that machines keep the same. Members
//! are `peer` (or `server`) lines. `bind` is the address this machine listens on, and the global
//! `localpeer` says which member this machine is. A member without an address is this machine,
//! and it listens on `bind`. `shards N` and a member's `shard K` divide the entries among members.

use uniproxy_config::model::{Address, PeerDef, PeersDef};
use uniproxy_config::value;

use crate::diag::Diags;
use crate::interp::email_alert::valid_name;
use crate::sections::{Directive, Kind, Section};

/// A member as the lines give it: name, address (none for this machine), line, shard.
type Member = (String, Option<Address>, usize, u32);

/// The `peers` sections, in order. A section whose members cannot be used is an error: its
/// stick tables would have no one to talk to.
pub fn build(sections: &[Section], diags: &mut Diags) -> Vec<PeersDef> {
    let localpeer = localpeer(sections);
    let mut out: Vec<PeersDef> = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Peers) {
        let Some(name) = s.name.clone() else {
            diags.error(s.line, "секция peers без имени");
            continue;
        };
        if !valid_name(&name) {
            diags.error(s.line, format!("неверное имя секции peers \"{name}\""));
            continue;
        }
        let mut members: Vec<Member> = Vec::new();
        let mut bind: Option<(Address, usize)> = None;
        let mut shards: u32 = 0;
        let mut ok = true;
        for d in &s.body {
            ok &= directive(d, &mut members, &mut bind, &mut shards, diags);
        }
        if out.iter().any(|p| p.name == name) {
            diags.error(s.line, format!("секция peers \"{name}\" уже объявлена"));
            continue;
        }
        if !ok {
            continue;
        }
        if localpeer.is_none() {
            diags.warn(s.line, format!("peers \"{name}\": нет localpeer в global, UniProxy считает себя членом с именем хоста; проверьте имена"));
        }
        let mut defs = Vec::new();
        for (member, addr, line, shard) in members {
            let is_local = localpeer.as_deref() == Some(member.as_str());
            let address = match (addr, is_local, &bind) {
                (Some(a), _, _) => a,
                (None, true, Some((b, _))) => b.clone(),
                (None, true, None) => {
                    diags.error(line, format!("peers \"{name}\": члену \"{member}\" нужен адрес или строка bind"));
                    ok = false;
                    continue;
                }
                (None, false, _) => {
                    diags.error(line, format!("peers \"{name}\": члену \"{member}\" нужен адрес ip:port"));
                    ok = false;
                    continue;
                }
            };
            if shard > shards {
                diags.error(line, format!("peers \"{name}\": shard {shard} члена \"{member}\" больше shards {shards}"));
                ok = false;
                continue;
            }
            defs.push(PeerDef { name: member, address, shard, file: String::new(), line });
        }
        if let (Some(l), Some((_, line))) = (&localpeer, &bind)
            && !defs.iter().any(|m| &m.name == l)
        {
            diags.error(*line, format!("peers \"{name}\": bind задан, а члена \"{l}\" (localpeer) нет"));
            ok = false;
        }
        if defs.is_empty() {
            diags.error(s.line, format!("секция peers \"{name}\" без членов"));
            ok = false;
        }
        if ok {
            out.push(PeersDef { name, localpeer: localpeer.clone(), members: defs, allow: Vec::new(), shards, tls: None, file: String::new(), line: s.line });
        }
    }
    out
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
fn directive(d: &Directive, members: &mut Vec<Member>, bind: &mut Option<(Address, usize)>, shards: &mut u32, diags: &mut Diags) -> bool {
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
        ("bind", [addr]) => match parse(&addr.text) {
            Ok(a) if bind.is_none() => {
                *bind = Some((a, d.line));
                true
            }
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
        ("disabled", _) => {
            diags.error(d.line, "disabled в секции peers не переносится: уберите секцию или её ссылки из stick-table");
            false
        }
        ("enabled", _) => true,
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
