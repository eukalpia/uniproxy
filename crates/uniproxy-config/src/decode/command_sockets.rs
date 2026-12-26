//! `listen.command_sockets`: сокеты, на которых говорят на языке stats-сокета HAProxy.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::ValueError;

use super::global::decode_token;
use super::listen_opts::{Role, decode_listener};
use super::util::{bool_value, get, typed};

/// Больше не бывает нужно, а каждый — это открытый файл.
const MOST: usize = 16;

/// Список сокетов с местом каждого.
pub(super) fn decode_command_sockets(d: &mut Diags, node: &Node) -> Vec<(CommandSocket, Pos)> {
    let Kind::Seq(items) = &node.kind else {
        d.err(node.pos, "command_sockets: ожидался список", Some("например: command_sockets: [\"unix:/run/uniproxy/admin.sock\"]".into()));
        return Vec::new();
    };
    if items.len() > MOST {
        d.err(node.pos, format!("command_sockets: сокетов не больше {MOST}"), None);
        return Vec::new();
    }
    items.iter().filter_map(|item| Some((decode_one(d, item)?, item.pos))).collect()
}

fn decode_one(d: &mut Diags, node: &Node) -> Option<CommandSocket> {
    let keys: &[Entry] = if let Kind::Map(entries) = &node.kind { entries } else { &[] };
    let listener = decode_listener(d, node, Role::Commands);
    let level = get(keys, "level").map_or(Some(AccessLevel::default()), |e| typed(d, &e.value, parse_level));
    let severity_output = get(keys, "severity_output").map_or(Some(SeverityOutput::default()), |e| typed(d, &e.value, parse_severity));
    let token = get(keys, "token").map_or(Some(None), |e| decode_token(d, &e.value).map(|t| Some(Secret(t))));
    let insecure = get(keys, "insecure").map_or(Some(false), |e| bool_value(d, &e.value));
    let (address, opts) = listener?;
    let socket = CommandSocket { address, opts, level: level?, severity_output: severity_output?, token: token?, insecure: insecure? };
    if is_for_other_machines(&socket.address) && socket.token.is_none() && !socket.insecure {
        d.err(
            node.pos,
            format!("сокет команд {} открыт другим машинам, а token нет", socket.address),
            Some(
                "HAProxy так разрешает, но у этого протокола нет ни пароля, ни шифрования: команды примут от любого, кто дойдёт до порта. \
                 Лучше unix-сокет или 127.0.0.1 (и ssh до него). Нужен именно порт — задайте token (первой командой тогда идёт \
                 auth <токен>) или, если сеть закрыта, insecure: true"
                    .into(),
            ),
        );
        return None;
    }
    Some(socket)
}

/// До адреса можно дойти не только с этой машины.
fn is_for_other_machines(address: &Address) -> bool {
    match address {
        Address::Unix(_) => false,
        Address::Ip(a) => !a.ip().to_canonical().is_loopback(),
        Address::Any { .. } | Address::Name { .. } => true,
    }
}

fn parse_level(s: &str) -> Result<AccessLevel, ValueError> {
    match s {
        "user" => Ok(AccessLevel::User),
        "operator" => Ok(AccessLevel::Operator),
        "admin" => Ok(AccessLevel::Admin),
        _ => Err(ValueError { message: format!("level: бывает user, operator или admin, а не \"{s}\""), hint: None }),
    }
}

fn parse_severity(s: &str) -> Result<SeverityOutput, ValueError> {
    match s {
        "none" => Ok(SeverityOutput::None),
        "number" => Ok(SeverityOutput::Number),
        "string" => Ok(SeverityOutput::String),
        _ => Err(ValueError { message: format!("severity_output: бывает none, number или string, а не \"{s}\""), hint: None }),
    }
}
