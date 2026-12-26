//! `stick-table` и `stick`: таблицы и привязка клиента к серверу.

use super::persist::{Condition, condition};
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;
use crate::time::parse_ms;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickTable {
    pub ttype: &'static str,
    pub store: Vec<String>,
    /// Entries (`size`), with `k` and `m` suffixes already applied.
    pub size: Option<u64>,
    /// Idle lifetime in milliseconds (`expire`).
    pub expire: Option<u64>,
    pub len: Option<u32>,
    /// `peers NAME`: the section that synchronises the table.
    pub peers: Option<String>,
    /// `recv-only`: the table only learns from the peers.
    pub recv_only: bool,
    pub nopurge: bool,
    /// `brates-factor`
    pub brates_factor: u32,
    /// `srvkey addr`
    pub servers_by_address: bool,
    /// What the declaration says that UniProxy does not do (`write-to`, `key`).
    pub unsupported: Option<String>,
    pub line: usize,
}

/// A `stick` line: `stick <action> <pattern> [table <name>] [if|unless <cond>]`, without the word
/// `stick`. `table` is `None` when the line names no table: the backend's own is used then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickLine {
    pub action: String,
    pub pattern: String,
    pub table: Option<String>,
    pub cond: Option<Condition>,
    pub line: usize,
}

/// The most entries that a table of UniProxy takes.
const MAX_SIZE: u64 = 100_000_000;

/// `stick-table type T size S [expire E] [store A,B] [nopurge] [len L]`.
pub(super) fn stick_table(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let mut ttype = None;
    let mut store = Vec::new();
    let mut peers = None;
    let mut recv_only = false;
    let mut nopurge = false;
    let (mut brates_factor, mut servers_by_address) = (1, false);
    let mut unsupported: Option<String> = None;
    let (mut size, mut expire, mut len) = (None, None, None);
    let mut i = 0;
    let mut ok = true;
    while i < args.len() {
        let opt = args[i].text.as_str();
        i += 1;
        match opt {
            "type" | "size" | "expire" | "len" => {
                let Some(v) = args.get(i) else {
                    cx.diags
                        .error(line, format!("stick-table: {opt} требует значение"));
                    return;
                };
                i += 1;
                match opt {
                    // `ipv4` is the name HAProxy 3.2 gives to what `ip` has always been.
                    "type" => match v.text.as_str() {
                        "ip" | "ipv4" => ttype = Some("ip"),
                        "ipv6" => ttype = Some("ipv6"),
                        "integer" => ttype = Some("integer"),
                        "string" => ttype = Some("string"),
                        "binary" => ttype = Some("binary"),
                        other => {
                            cx.diags.error(line, format!("stick-table: type {other:?}: нужен ip, ipv6, integer, string или binary"));
                            ok = false;
                        }
                    },
                    "size" => match count(&v.text) {
                        Some(n) => {
                            if n > MAX_SIZE {
                                cx.diags.warn(line, format!("stick-table: size {}: в таблице UniProxy до {MAX_SIZE} записей, взято столько", v.text));
                            }
                            size = Some(n.min(MAX_SIZE));
                        }
                        None => {
                            cx.diags.error(line, format!("stick-table: size \"{}\": число записей с k или m", v.text));
                            ok = false;
                        }
                    },
                    "expire" => match parse_ms(&v.text) {
                        Ok(ms) => expire = Some(ms),
                        Err(e) => {
                            cx.diags.error(line, format!("stick-table: expire: {e}"));
                            ok = false;
                        }
                    },
                    _ => match v.text.parse::<u32>() {
                        Ok(n) => len = Some(n),
                        Err(_) => {
                            cx.diags.error(line, format!("stick-table: len \"{}\": ожидалось число", v.text));
                            ok = false;
                        }
                    },
                }
            }
            "store" => {
                let Some(v) = args.get(i) else {
                    cx.diags.error(line, "stick-table: store требует значение");
                    return;
                };
                i += 1;
                store.extend(v.text.split(',').map(str::to_string));
            }
            "nopurge" => nopurge = true,
            "recv-only" => recv_only = true,
            "peers" => match args.get(i) {
                Some(v) => {
                    peers = Some(v.text.clone());
                    i += 1;
                }
                None => {
                    cx.diags.error(line, "stick-table: peers требует имя секции");
                    ok = false;
                }
            },
            "brates-factor" => {
                match args.get(i).and_then(|v| v.text.parse().ok()).filter(|n| (1..=1024).contains(n)) {
                    Some(n) => brates_factor = n,
                    None => {
                        cx.diags.error(line, "stick-table: brates-factor: нужно число от 1 до 1024");
                        ok = false;
                    }
                }
                i += 1;
            }
            "srvkey" => {
                match args.get(i).map(|v| v.text.as_str()) {
                    Some("name") => servers_by_address = false,
                    Some("addr") => servers_by_address = true,
                    _ => {
                        cx.diags.error(line, "stick-table: srvkey: нужно name или addr");
                        ok = false;
                    }
                }
                i += 1;
            }
            "write-to" | "key" => {
                i += 1; // its value
                unsupported.get_or_insert_with(|| format!("параметр \"{opt}\" не переносится"));
            }
            other => {
                cx.diags.error(
                    line,
                    format!("stick-table: неизвестный параметр \"{other}\""),
                );
                ok = false;
            }
        }
    }
    if !ok {
        return;
    }
    let Some(ttype) = ttype else {
        cx.diags.error(line, "stick-table: нужен type");
        return;
    };
    p.stick_tables.push(StickTable { ttype, store, size, expire, len, peers, recv_only, nopurge, brates_factor, servers_by_address, unsupported, line });
}

/// `1000`, `200k`, `1m`: a count of entries (HAProxy's `size`: `k`, `m` and `g` are powers of 1024).
fn count(text: &str) -> Option<u64> {
    let (digits, mult) = match text.strip_suffix(['k', 'm', 'g']) {
        Some(d) => (d, match text.as_bytes()[d.len()] { b'k' => 1 << 10, b'm' => 1 << 20, _ => 1 << 30 }),
        None => (text, 1),
    };
    digits.parse::<u64>().ok()?.checked_mul(mult).filter(|&n| n > 0)
}

/// `stick match|on|store-request|store-response <pattern> [table <name>] [if|unless <cond>]`.
pub(super) fn stick_line(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>) {
    let (args, line) = (&d.words[1..], d.line);
    let Some(action) = args.first() else {
        cx.diags.error(line, "stick: нужно действие: match, on, store-request или store-response");
        return;
    };
    if !matches!(action.text.as_str(), "match" | "on" | "store-request" | "store-response") {
        cx.diags.error(line, format!("stick {}: неизвестное действие", action.text));
        return;
    }
    let Some(pattern) = args.get(1) else {
        cx.diags.error(line, format!("stick {}: нужен ключ (выражение)", action.text));
        return;
    };
    let cond_at = args.iter().position(|w| w.is("if") || w.is("unless")).filter(|&i| i > 1);
    let end = cond_at.unwrap_or(args.len());
    let table = match &args[2..end] {
        [] => None,
        [t, name] if t.is("table") => Some(name.text.clone()),
        _ => {
            cx.diags.error(line, format!("stick {}: допустимо только \"table ИМЯ\" до условия", action.text));
            return;
        }
    };
    let cond = match cond_at {
        None => None,
        Some(i) => match condition(d, i + 1, cx) {
            Some(c) => Some(c),
            None => return,
        },
    };
    p.stick.push(StickLine { action: action.text.clone(), pattern: pattern.text.clone(), table, cond, line });
}
