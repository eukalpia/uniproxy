//! The state of the `peers` sections, as `show peers` and the metrics show it. The runtime
//! publishes a snapshot (once a second, and when a session starts or ends), and the admin side only
//! reads it, so a request never waits for the threads that move the tables.
//!
//! The text is HAProxy's `show peers` (management.txt), without the fields that have no counterpart
//! here: the pointers and the task counters (`task_calls`, `flags`, `appctx`, `st0`/`st1`), the
//! dates of the last change (`last_change`), `reconnect`/`heartbeat` timers, `confirm`, `tx_hbt`,
//! `no_hbt`, and the dictionary caches (`dict`, which UniProxy does not keep).

use std::fmt::Write;
use std::sync::{Arc, Mutex};

/// The sections of the configuration with a table, as they are now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeersState {
    pub sections: Vec<PeersSection>,
}

/// Shared by the runtime (writes) and the admin side (reads).
pub type PeersShared = Arc<Mutex<PeersState>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersSection {
    pub name: String,
    /// `resync_timeout`: the time left until the table is taken as it is (reload only), if any.
    pub resync_left_ms: Option<u64>,
    pub members: Vec<PeersMember>,
    /// The tables of the section, by name, with their entries.
    pub tables: Vec<(String, usize)>,
    /// Whether the table is complete: a teacher or every shard has sent all of it.
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersMember {
    pub name: String,
    pub local: bool,
    /// The address as it is used now: a resolved address of a name, or the configured one.
    pub addr: String,
    /// `status`: `ESTA` while a session is established, otherwise `NONE`.
    pub established: bool,
    /// `last_hdshk`: the time since the last session was established, if one was.
    pub last_handshake_ms: Option<u64>,
    /// The time since anything was last received from the member, if anything was.
    pub last_heard_ms: Option<u64>,
    /// `new_conn`: sessions opened to this member since the start.
    pub new_conn: u64,
    /// `proto_err`: sessions that ended with a protocol error.
    pub proto_err: u64,
    /// `coll`: sessions replaced by a newer one with the same member.
    pub collisions: u64,
    /// `rx_hbt`: heartbeats received.
    pub heartbeats_in: u64,
    /// Table updates sent and received by the current session (0 without one).
    pub updates_out: u64,
    pub updates_in: u64,
    pub tables: Vec<PeersTable>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersTable {
    pub name: String,
    /// `last_acked`: the last update the member acknowledged.
    pub acked: u32,
    /// `last_pushed`: the last update sent to it.
    pub pushed: u32,
    /// `localupdate`: the last local update of the table.
    pub local_update: u32,
}

impl PeersTable {
    /// The updates of the table that are not yet sent to the member.
    pub fn pending(&self) -> u32 {
        self.local_update.wrapping_sub(self.pushed)
    }
}

/// The text of `show peers` for `sections`. `only` names one section; `None` lists them all.
/// Returns `None` when `only` names no section.
pub fn show(state: &PeersState, only: Option<&str>) -> Option<String> {
    let mut out = String::new();
    let mut found = false;
    for s in &state.sections {
        if only.is_some_and(|name| name != s.name) {
            continue;
        }
        found = true;
        let resync = match s.resync_left_ms {
            Some(ms) => format!("{}s", ms.div_ceil(1000)),
            None => "<NEVER>".to_string(),
        };
        let _ = writeln!(out, "{}: id={} disabled=0 resync_timeout={resync} complete={}", s.name, s.name, u8::from(s.complete));
        for (name, entries) in &s.tables {
            let _ = writeln!(out, "  table: id={name} entries={entries}");
        }
        for m in &s.members {
            let _ = writeln!(
                out,
                "  id={}({}) addr={} status={} last_hdshk={} new_conn={} proto_err={} coll={} rx_hbt={}",
                m.name,
                if m.local { "local" } else { "remote" },
                m.addr,
                if m.established { "ESTA" } else { "NONE" },
                m.last_handshake_ms.map_or("<NEVER>".to_string(), |ms| format!("{}s", ms / 1000)),
                m.new_conn,
                m.proto_err,
                m.collisions,
                m.heartbeats_in,
            );
            let _ = writeln!(out, "        last_heard={} updates_out={} updates_in={}", ago(m.last_heard_ms), m.updates_out, m.updates_in);
            for t in &m.tables {
                let _ = writeln!(
                    out,
                    "        table: id={} last_acked={} last_pushed={} localupdate={} pending={}",
                    t.name,
                    t.acked,
                    t.pushed,
                    t.local_update,
                    t.pending()
                );
            }
        }
    }
    found.then_some(out)
}

/// `<n>s`, or `<NEVER>` when there is no time to show.
fn ago(ms: Option<u64>) -> String {
    ms.map_or("<NEVER>".to_string(), |ms| format!("{}s", ms / 1000))
}

/// The state as Prometheus text. The labels are the section and the member; `<section>` is a name
/// from the configuration, so it is always a valid label value.
pub fn prometheus(state: &PeersState, out: &mut String) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "# TYPE uniproxy_peer_up gauge");
    let _ = writeln!(out, "# TYPE uniproxy_peer_updates_sent_total counter");
    let _ = writeln!(out, "# TYPE uniproxy_peer_updates_received_total counter");
    let _ = writeln!(out, "# TYPE uniproxy_peer_last_contact_seconds gauge");
    let _ = writeln!(out, "# TYPE uniproxy_peer_table_entries gauge");
    let _ = writeln!(out, "# TYPE uniproxy_peer_table_pending_updates gauge");
    let _ = writeln!(out, "# TYPE uniproxy_peers_resync_complete gauge");
    for s in &state.sections {
        let sec = prom_label(&s.name);
        let _ = writeln!(out, "uniproxy_peers_resync_complete{{section=\"{sec}\"}} {}", u8::from(s.complete));
        for (table, entries) in &s.tables {
            let _ = writeln!(out, "uniproxy_peer_table_entries{{section=\"{sec}\",table=\"{}\"}} {entries}", prom_label(table));
        }
        for m in &s.members {
            let labels = format!("section=\"{sec}\",peer=\"{}\"", prom_label(&m.name));
            let _ = writeln!(out, "uniproxy_peer_up{{{labels}}} {}", u8::from(m.established));
            let _ = writeln!(out, "uniproxy_peer_updates_sent_total{{{labels}}} {}", m.updates_out);
            let _ = writeln!(out, "uniproxy_peer_updates_received_total{{{labels}}} {}", m.updates_in);
            if let Some(ms) = m.last_heard_ms {
                let _ = writeln!(out, "uniproxy_peer_last_contact_seconds{{{labels}}} {}", ms as f64 / 1000.0);
            }
            for t in &m.tables {
                let _ = writeln!(out, "uniproxy_peer_table_pending_updates{{{labels},table=\"{}\"}} {}", prom_label(&t.name), t.pending());
            }
        }
    }
}

/// A label value: quotes and backslashes escaped, line breaks replaced.
pub fn prom_label(v: &str) -> String {
    v.chars()
        .map(|c| match c {
            '"' => "\\\"".to_string(),
            '\\' => "\\\\".to_string(),
            '\n' | '\r' => " ".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// The state as JSON (`/peers.json`). Written by hand: the strings are names and addresses, escaped
/// for quotes, backslashes and control characters.
pub fn json(state: &PeersState) -> String {
    let mut out = String::from("{\"sections\":[");
    for (i, s) in state.sections.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"name\":{},\"complete\":{},\"resync_left_ms\":{},\"tables\":[",
            json_str(&s.name),
            s.complete,
            opt(s.resync_left_ms)
        ));
        for (j, (name, entries)) in s.tables.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str(&format!("{{\"name\":{},\"entries\":{entries}}}", json_str(name)));
        }
        out.push_str("],\"members\":[");
        for (j, m) in s.members.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":{},\"local\":{},\"addr\":{},\"established\":{},\"last_handshake_ms\":{},\"last_heard_ms\":{},\"new_conn\":{},\"proto_err\":{},\"collisions\":{},\"heartbeats_in\":{},\"updates_out\":{},\"updates_in\":{},\"tables\":[",
                json_str(&m.name),
                m.local,
                json_str(&m.addr),
                m.established,
                opt(m.last_handshake_ms),
                opt(m.last_heard_ms),
                m.new_conn,
                m.proto_err,
                m.collisions,
                m.heartbeats_in,
                m.updates_out,
                m.updates_in,
            ));
            for (k, t) in m.tables.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                out.push_str(&format!(
                    "{{\"name\":{},\"acked\":{},\"pushed\":{},\"local_update\":{},\"pending\":{}}}",
                    json_str(&t.name),
                    t.acked,
                    t.pushed,
                    t.local_update,
                    t.pending()
                ));
            }
            out.push_str("]}");
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

fn opt(v: Option<u64>) -> String {
    v.map_or("null".to_string(), |v| v.to_string())
}

fn json_str(v: &str) -> String {
    let mut out = String::from("\"");
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
