//! `guid` of the haproxy.cfg: one namespace for proxies, servers and listeners, as in HAProxy. A
//! repeat is an error at the later line, and it names the earlier one.

use std::collections::HashMap;

use crate::interp::{Ctx, Proxy};

pub(crate) fn check(proxies: &[Proxy], cx: &mut Ctx<'_>) {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut found: Vec<(String, usize)> = Vec::new();
    for p in proxies {
        if let Some(g) = &p.ident.guid {
            found.push((g.value.clone(), g.line));
        }
        for s in &p.servers {
            if let Some(g) = &s.params.guid {
                found.push((g.clone(), s.line));
            }
        }
        for b in &p.binds {
            // The listener's guid is its prefix and `-0`: that is what the loader will make of it.
            if let Some(g) = &b.extra.sock.names.guid_prefix {
                found.push((format!("{}-0", g.value), g.line));
            }
        }
    }
    for (value, line) in found {
        if let Some(first) = seen.get(&value) {
            cx.diags.error(line, format!("guid \"{value}\" уже занят: строка {first}"));
        } else {
            seen.insert(value, line);
        }
    }
}
