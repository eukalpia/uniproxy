//! `stick-table`, `stick` и `track-sc0`: таблицы, привязка клиента к серверу и ключ счётчиков.

use super::persist::{Condition, condition};
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;
use crate::time::parse_ms;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackKey {
    Src,
    Header(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    pub key: TrackKey,
    pub table: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickTable {
    pub ttype: String,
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

/// `stick-table type T size S [expire E] [store A,B] [nopurge] [len L]`.
pub(super) fn stick_table(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let mut ttype = None;
    let mut store = Vec::new();
    let mut peers = None;
    let mut recv_only = false;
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
                    "type" => ttype = Some(v.text.clone()),
                    "size" => match count(&v.text) {
                        Some(n) => size = Some(n),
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
            "nopurge" => {}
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
            "write-to" | "key" => {
                cx.diags.error(
                    line,
                    format!("stick-table: параметр \"{opt}\" не переносится"),
                );
                ok = false;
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
    p.stick_tables.push(StickTable { ttype, store, size, expire, len, peers, recv_only, line });
}

/// `1000`, `200k`, `1m`: a count of entries (HAProxy's `size`).
fn count(text: &str) -> Option<u64> {
    let (digits, mult) = match text.strip_suffix('k') {
        Some(d) => (d, 1_000),
        None => match text.strip_suffix('m') {
            Some(d) => (d, 1_000_000),
            None => (text, 1),
        },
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

/// `track-sc0 src|hdr(имя) [table NAME]`.
pub(super) fn track(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(key) = rest.first() else {
        cx.diags.error(line, "track-sc0: нужен ключ");
        return;
    };
    let key = if key.text == "src" {
        TrackKey::Src
    } else if let Some(name) = key
        .text
        .strip_prefix("hdr(")
        .or_else(|| key.text.strip_prefix("req.hdr("))
        .and_then(|r| r.strip_suffix(')'))
    {
        TrackKey::Header(name.to_ascii_lowercase())
    } else {
        cx.diags.error(
            line,
            format!(
                "track-sc0 {}: ключ не поддерживается (src или hdr(имя))",
                key.text
            ),
        );
        return;
    };
    let table = match &rest[1..] {
        [] => None,
        [t, name] if t.is("table") => Some(name.text.clone()),
        _ => {
            cx.diags
                .error(line, "track-sc0: допустимо только \"table ИМЯ\"");
            return;
        }
    };
    p.track_sc0 = Some(Track { key, table, line });
}
