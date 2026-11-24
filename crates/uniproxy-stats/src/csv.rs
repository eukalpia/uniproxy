//! CSV rendering that mirrors the familiar `show stat` output.
//!
//! This is a subset of HAProxy's columns, with the same names where they exist. The
//! columns are not at HAProxy's positions, so tools that index by position will not
//! work with it. Parse by the header, which starts with `#`. Empty cells mean
//! "not applicable", as in HAProxy. Averages are over all time, in whole
//! milliseconds (HAProxy uses the last 1024 requests).

use std::fmt::Write as _;

use crate::hist::Histogram;
use crate::snapshot::{BackendStats, FrontendStats, ServerStats, Snapshot, Traffic};

/// Header fields, in output order. Each row has exactly one cell per column.
pub(crate) const COLUMNS: [&str; 30] = [
    "pxname",
    "svname",
    "type",
    "scur",
    "stot",
    "bin",
    "bout",
    "dreq",
    "ereq",
    "econ",
    "eresp",
    "wretr",
    "req_tot",
    "req_rate",
    "rate",
    "status",
    "weight",
    "bck",
    "chkfail",
    "chkdown",
    "lastchg",
    "hrsp_1xx",
    "hrsp_2xx",
    "hrsp_3xx",
    "hrsp_4xx",
    "hrsp_5xx",
    "hrsp_other",
    "ctime",
    "rtime",
    "ttime",
];

impl Snapshot {
    /// Renders the snapshot as CSV: a `#` header line, then one row per frontend,
    /// backend and server. `type` is 0 for frontends, 1 for backends and 2 for servers.
    pub fn csv(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# {}", COLUMNS.join(","));
        for f in &self.frontends {
            row(&mut out, &frontend_cells(f));
        }
        for b in &self.backends {
            row(&mut out, &backend_cells(b));
        }
        for s in &self.servers {
            row(&mut out, &server_cells(s));
        }
        out
    }
}

fn row(out: &mut String, cells: &[String]) {
    debug_assert_eq!(
        cells.len(),
        COLUMNS.len(),
        "CSV row width must match the header"
    );
    let escaped: Vec<String> = cells.iter().map(|c| escape(c)).collect();
    let _ = writeln!(out, "{}", escaped.join(","));
}

/// RFC 4180 quoting: wrap in quotes when the cell has a comma, quote or line break,
/// and double any quote inside.
fn escape(cell: &str) -> String {
    if cell.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell.to_string()
    }
}

/// Cells for the traffic columns that backends and servers share (scur..req_rate, minus
/// the `dreq`/`ereq` gap). Occupies columns 3..=13.
fn traffic_cells(t: &Traffic) -> Vec<String> {
    vec![
        t.sessions_current.to_string(),
        t.sessions_total.to_string(),
        t.bytes_in.to_string(),
        t.bytes_out.to_string(),
        String::new(), // dreq
        String::new(), // ereq
        t.connect_errors.to_string(),
        t.response_errors.to_string(),
        t.retries.to_string(),
        t.requests_total.to_string(),
        t.requests_rate.to_string(),
    ]
}

fn response_cells(classes: &[u64; 6]) -> Vec<String> {
    classes.iter().map(u64::to_string).collect()
}

fn mean_ms(h: &Histogram) -> String {
    h.mean()
        .map(|d| d.as_millis().to_string())
        .unwrap_or_default()
}

fn timing_cells(t: &Traffic) -> Vec<String> {
    vec![
        mean_ms(&t.connect_time),
        mean_ms(&t.response_time),
        mean_ms(&t.total_time),
    ]
}

fn empties(n: usize) -> Vec<String> {
    vec![String::new(); n]
}

fn frontend_cells(f: &FrontendStats) -> Vec<String> {
    let mut c = vec![
        f.name.clone(),
        "FRONTEND".into(),
        "0".into(),
        f.connections_current.to_string(),
        f.connections_total.to_string(),
        f.bytes_in.to_string(),
        f.bytes_out.to_string(),
        f.denied.to_string(),
        f.errors.to_string(),
        String::new(), // econ
        String::new(), // eresp
        String::new(), // wretr
        f.requests_total.to_string(),
        f.requests_rate.to_string(),
        f.connections_rate.to_string(), // rate: sessions (connections) per second
        "OPEN".into(),
    ];
    c.extend(empties(5)); // weight, bck, chkfail, chkdown, lastchg
    c.extend(response_cells(&f.responses));
    c.extend(empties(3)); // ctime, rtime, ttime
    c
}

fn backend_cells(b: &BackendStats) -> Vec<String> {
    let t = &b.traffic;
    let mut c = vec![b.name.clone(), "BACKEND".into(), "1".into()];
    c.extend(traffic_cells(t));
    c.push(String::new()); // rate
    c.push(if b.is_up() { "UP" } else { "DOWN" }.into());
    c.extend(empties(5)); // weight, bck, chkfail, chkdown, lastchg
    c.extend(response_cells(&t.responses));
    c.extend(timing_cells(t));
    c
}

fn server_cells(s: &ServerStats) -> Vec<String> {
    let t = &s.traffic;
    let mut c = vec![s.backend.clone(), s.name.clone(), "2".into()];
    c.extend(traffic_cells(t));
    c.push(String::new()); // rate
    c.push(if s.up { "UP" } else { "DOWN" }.into());
    c.push(s.weight.to_string());
    c.push(u8::from(s.backup).to_string());
    c.push(s.check_failures.to_string());
    c.push(s.down_transitions.to_string());
    c.push(s.last_change_secs.to_string());
    c.extend(response_cells(&t.responses));
    c.extend(timing_cells(t));
    c
}
