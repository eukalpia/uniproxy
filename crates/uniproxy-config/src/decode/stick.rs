//! Блок `stick_tables`.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::Node;
use crate::value;

use super::util::{block, bool_value, fields, get, parse_count, plain_typed, required, string_list, text, typed, valid_ident};

const STICK_KEYS: &[&str] = &["type", "len", "size", "expire", "store", "peers", "recv_only", "nopurge", "brates_factor", "srvkey"];

/// `stick_tables: { <имя>: { type, len, size, expire, store } }`. Значения проверяются при
/// сборке сервиса (там известны типы данных).
pub(super) fn decode_stick_tables(d: &mut Diags, node: &Node) -> Vec<StickTableDef> {
    let Some(tables) = block(d, node) else { return Vec::new() };
    let mut out = Vec::new();
    for t in tables {
        if !valid_ident(&t.key) {
            d.err(t.key_pos, format!("неверное имя таблицы \"{}\"", t.key), None);
            continue;
        }
        let Some(f) = fields(d, &t.value, STICK_KEYS) else { continue };
        let key_type = required(d, f, t.value.pos, "type").and_then(|n| text(d, n)).map(str::to_string);
        let len = match get(f, "len") {
            Some(e) => match plain_typed(d, &e.value, "ожидалось целое число", parse_count) {
                Some(v) => match u32::try_from(v) {
                    Ok(v) => Some(Some(v)),
                    Err(_) => {
                        d.err(e.value.pos, format!("len слишком большой: {v}"), None);
                        None
                    }
                },
                None => None,
            },
            None => Some(None),
        };
        let size = required(d, f, t.value.pos, "size").and_then(|n| text(d, n)).and_then(|s| {
            let (digits, mult) = match s.strip_suffix('k') {
                Some(x) => (x, 1_000),
                None => match s.strip_suffix('m') {
                    Some(x) => (x, 1_000_000),
                    None => (s, 1),
                },
            };
            match digits.parse::<u64>() {
                Ok(n) if n > 0 && n.checked_mul(mult).is_some_and(|v| v <= 100_000_000) => Some(n * mult),
                _ => {
                    d.err(t.value.pos, format!("size: ожидалось число записей от 1 до 100m, получено \"{s}\""), None);
                    None
                }
            }
        });
        let expire = match get(f, "expire") {
            Some(e) => typed(d, &e.value, value::parse_duration),
            None => Some(Duration::from_secs(60)),
        };
        let store = match get(f, "store") {
            Some(e) => string_list(d, &e.value, "store").map(|v| v.into_iter().map(|(s, _)| s).collect()),
            None => Some(Vec::new()),
        };
        let peers = match get(f, "peers") {
            Some(e) => text(d, &e.value).map(|name| {
                Some(PeersRef { name: name.to_string(), line: e.value.pos.line, col: e.value.pos.col })
            }),
            None => Some(None),
        };
        let recv_only = match get(f, "recv_only") {
            Some(e) => bool_value(d, &e.value),
            None => Some(false),
        };
        if recv_only == Some(true) && matches!(peers, Some(None)) {
            d.err(t.value.pos, "recv_only нужен вместе с peers", None);
        }
        let nopurge = match get(f, "nopurge") {
            Some(e) => bool_value(d, &e.value),
            None => Some(false),
        };
        let brates_factor = match get(f, "brates_factor") {
            Some(e) => plain_typed(d, &e.value, "ожидалось целое число", |s| match s.parse::<u32>() {
                Ok(n) if (1..=1024).contains(&n) => Ok(n),
                _ => Err(value::ValueError { message: format!("brates_factor: число от 1 до 1024, а не \"{s}\""), hint: None }),
            }),
            None => Some(1),
        };
        let servers_by_address = match get(f, "srvkey") {
            Some(e) => typed(d, &e.value, |s| match s {
                "name" => Ok(false),
                "addr" => Ok(true),
                _ => Err(value::ValueError { message: format!("srvkey: name или addr, а не \"{s}\""), hint: None }),
            }),
            None => Some(false),
        };
        let (Some(brates_factor), Some(servers_by_address)) = (brates_factor, servers_by_address) else { continue };
        let (Some(key_type), Some(len), Some(size), Some(expire), Some(store), Some(peers), Some(recv_only), Some(nopurge)) = (key_type, len, size, expire, store, peers, recv_only, nopurge) else { continue };
        out.push(StickTableDef { name: t.key.clone(), key_type, len, size, expire, store, peers, recv_only, nopurge, brates_factor, servers_by_address, file: d.file().to_string(), line: t.key_pos.line });
    }
    out
}
