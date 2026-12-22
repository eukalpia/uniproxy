//! `stick-table` и `track-sc0`: таблицы счётчиков и ключ, по которому они ведутся.

use super::{Ctx, Proxy};
use crate::lexer::Word;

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
    pub line: usize,
}

/// `stick-table type T size S [expire E] [store A,B] [nopurge] [len L]`.
pub(super) fn stick_table(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let mut ttype = None;
    let mut store = Vec::new();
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
                if opt == "type" {
                    ttype = Some(v.text.clone());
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
            "peers" | "write-to" | "key" => {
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
    p.stick_tables.push(StickTable { ttype, store, line });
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
