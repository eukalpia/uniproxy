//! `stick` lines of a backend, and the stick tables they keep clients in. A table is named as its
//! section is; a `stick` line without `table` uses the backend's own `stick-table`.

use std::time::Duration;

use crate::interp::{Ctx, Proxy, StickLine};
use uniproxy_config::model::{PeersRef, RuleText, StickTableDef};

/// The table a `stick` line of `p` uses, by name, or why there is none.
fn used_name<'a>(p: &'a Proxy, s: &'a StickLine) -> Result<&'a str, &'static str> {
    match (&s.table, p.stick_tables.len(), &p.name) {
        (Some(name), ..) | (None, 1, Some(name)) => Ok(name),
        (None, 1, None) => Err("stick без table: у бэкенда нет имени, которое дало бы имя таблице"),
        _ => Err("stick без table: нужна ровно одна stick-table в этой секции"),
    }
}

/// The `stick:` lines of a backend, with the table of each named.
pub(super) fn lines(back: &Proxy, cx: &mut Ctx<'_>) -> Option<Vec<RuleText>> {
    let mut out = Vec::with_capacity(back.stick.len());
    for s in &back.stick {
        match used_name(back, s) {
            Ok(table) => {
                let cond = s.cond.as_ref().map(|c| format!(" {}", c.text)).unwrap_or_default();
                let text = format!("{} {} table {table}{cond}", s.action, s.pattern);
                out.push(RuleText { text, file: String::new(), line: s.line, col: 0 });
            }
            Err(why) => cx.diags.error(s.line, why),
        }
    }
    (out.len() == back.stick.len()).then_some(out)
}

/// The stick tables the `stick` lines of all backends use, each declared by the section that
/// names it. A table is kept only when a line uses it.
pub(super) fn tables(proxies: &[Proxy], cx: &mut Ctx<'_>) -> Vec<StickTableDef> {
    let mut used: Vec<(String, usize)> = Vec::new();
    for p in proxies.iter().filter(|p| p.is_backend()) {
        for s in &p.stick {
            // What has no table is reported by `lines`.
            if let Ok(name) = used_name(p, s)
                && !used.iter().any(|(n, _)| n == name)
            {
                used.push((name.to_string(), s.line));
            }
        }
    }
    let mut out = Vec::new();
    for (name, line) in used {
        let declared = proxies.iter().find(|q| q.name.as_deref() == Some(name.as_str()) && !q.stick_tables.is_empty());
        let Some(q) = declared else {
            cx.diags.error(line, format!("stick: нет stick-table с именем \"{name}\" (таблица берётся из секции с этим именем)"));
            continue;
        };
        let [t] = q.stick_tables.as_slice() else {
            cx.diags.error(q.line, "несколько stick-table в одной секции не переносятся");
            continue;
        };
        let Some(size) = t.size else {
            cx.diags.error(t.line, "stick-table без size не переносится");
            continue;
        };
        // HAProxy keeps the id of the server in every table that a `stick` line uses.
        let mut store: Vec<String> = t.store.clone();
        if !store.iter().any(|s| s == "server_id") {
            store.insert(0, "server_id".to_string());
        }
        if t.expire.is_none() {
            cx.diags.warn(t.line, "stick-table без expire: запись живёт 60 с, как по умолчанию в UniProxy");
        }
        out.push(StickTableDef {
            name,
            key_type: t.ttype.clone(),
            len: t.len,
            size,
            expire: t.expire.map_or(Duration::from_secs(60), Duration::from_millis),
            store,
            peers: t.peers.as_ref().map(|n| PeersRef { name: n.clone(), line: t.line, col: 1 }),
            recv_only: t.recv_only,
            file: String::new(),
            line: t.line,
        });
    }
    out
}
