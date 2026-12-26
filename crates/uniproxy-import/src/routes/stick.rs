//! `stick` lines of a backend, and the stick tables they keep clients in. A table is named as its
//! section is; a `stick` line without `table` uses the backend's own `stick-table`.

use std::collections::HashSet;
use std::time::Duration;

use crate::interp::{Ctx, Proxy, StickLine};
use uniproxy_config::model::{PeersRef, RuleText, StickTableDef};

/// Without `expire` an entry stays until its place is needed. This is the longest time that HAProxy
/// knows.
const NEVER: Duration = Duration::from_secs(24 * 24 * 3600);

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

/// The stick tables of the configuration, each under the name of the section that declares it. One
/// that UniProxy cannot have is left out with a warning, and a rule that names it is an error.
pub(super) fn tables(proxies: &[Proxy], cx: &mut Ctx<'_>) -> Vec<StickTableDef> {
    let sticky: HashSet<&str> = proxies.iter().flat_map(|p| p.stick.iter().filter_map(|s| used_name(p, s).ok())).collect();
    let mut out: Vec<StickTableDef> = Vec::new();
    for p in proxies.iter().filter(|p| !p.stick_tables.is_empty()) {
        match define(p, &sticky) {
            Ok(table) if out.iter().any(|other| other.name == table.name) => {
                cx.diags.error(table.line, format!("stick-table с именем {} уже есть", table.name));
            }
            Ok(table) => out.push(table),
            Err((line, why)) => cx.diags.warn(line, format!("stick-table не переносится: {why}")),
        }
    }
    out
}

/// The table of the section `p`, or the line and the reason why it cannot be. `sticky`: the tables
/// that `stick` lines use.
fn define(p: &Proxy, sticky: &HashSet<&str>) -> Result<StickTableDef, (usize, String)> {
    let t = match p.stick_tables.as_slice() {
        [t] => t,
        all => return Err((all[1].line, "в секции их несколько".into())),
    };
    let fail = |why: &str| (t.line, why.to_string());
    let name = p.name.clone().ok_or_else(|| fail("у секции нет имени, которое дало бы имя таблице"))?;
    if let Some(why) = &t.unsupported {
        return Err(fail(why));
    }
    let mut store = t.store.clone();
    // HAProxy keeps the id of the server in every table that a `stick` line uses.
    if sticky.contains(name.as_str()) && !store.iter().any(|s| s == "server_id") {
        store.insert(0, "server_id".to_string());
    }
    if store.is_empty() {
        return Err(fail("без store ей нечего хранить"));
    }
    Ok(StickTableDef {
        name,
        key_type: t.ttype.to_owned(),
        len: t.len,
        size: t.size.ok_or_else(|| fail("нет size"))?,
        expire: t.expire.map_or(NEVER, Duration::from_millis),
        store,
        peers: t.peers.as_ref().map(|n| PeersRef { name: n.clone(), line: t.line, col: 1 }),
        recv_only: t.recv_only,
        nopurge: t.nopurge,
        brates_factor: t.brates_factor,
        servers_by_address: t.servers_by_address,
        file: String::new(),
        line: t.line,
    })
}
