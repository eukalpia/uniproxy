//! `stick_tables` of the output: the tables that `stick` lines use.
use super::quote;
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::StickTableDef;

pub(super) fn tables(out: &mut String, defs: &[StickTableDef]) {
    let _ = writeln!(out, "stick_tables:");
    for t in defs {
        let _ = writeln!(out, "  {}:", quote(&t.name));
        let _ = writeln!(out, "    type: {}", quote(&t.key_type));
        if let Some(n) = t.len {
            let _ = writeln!(out, "    len: {n}");
        }
        let _ = writeln!(out, "    size: {}", t.size);
        let _ = writeln!(out, "    expire: {}", quote(&format_ms(t.expire.as_millis() as u64)));
        let store: Vec<String> = t.store.iter().map(|s| quote(s)).collect();
        let _ = writeln!(out, "    store: [{}]", store.join(", "));
        if let Some(p) = &t.peers {
            let _ = writeln!(out, "    peers: {}", quote(&p.name));
        }
        if t.recv_only {
            let _ = writeln!(out, "    recv_only: true");
        }
        if t.nopurge {
            let _ = writeln!(out, "    nopurge: true");
        }
        if t.brates_factor != 1 {
            let _ = writeln!(out, "    brates_factor: {}", t.brates_factor);
        }
        if t.servers_by_address {
            let _ = writeln!(out, "    srvkey: addr");
        }
    }
}
