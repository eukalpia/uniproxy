//! Prometheus text exposition format 0.0.4, named like HAProxy's built-in exporter.
//!
//! Families, label names and HELP texts follow HAProxy's promex service
//! (`addons/promex/service-prometheus.c`) and the `alt_name` and `desc` columns of
//! `src/stats.c` and `src/stats-proxy.c`:
//!
//! - `haproxy_process_*` (no labels), `haproxy_frontend_*` (`proxy`),
//!   `haproxy_backend_*` (`proxy`), `haproxy_server_*` (`proxy`, `server`);
//! - `state` on the status families, `code` (`1xx` ... `5xx`, `other`) on HTTP responses.
//!
//! HAProxy has no histograms. Our latency histograms stay as `uniproxy_*_seconds`
//! families. The per-second session rate takes HAProxy's `current_session_rate` name,
//! and the frontend HTTP request rate, which HAProxy does not export, keeps `uniproxy_`.
//! See `docs/learn/31-prometheus.md` for the differences that remain.
//!
//! Rendering allocates nothing per line: labels live on the stack and numbers are
//! formatted straight into the caller's `String`. Only the family names built per
//! family (a few dozen per scrape) allocate.

use std::fmt::{Display, Write as _};

use crate::hist::{BUCKETS, Histogram};
use crate::snapshot::{BackendStats, FrontendStats, HTTP_CLASSES, ServerStats, Snapshot, Traffic};
use crate::tally::Admin;

/// One `name="value"` label of a series.
type Pair<'a> = (&'static str, &'a str);

/// `code` label values, in the order of [`Traffic::responses`].
const CLASS_CODES: [&str; HTTP_CLASSES] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];

/// Backend `state` values. Index 1 is UP.
const BACKEND_STATES: [&str; 2] = ["DOWN", "UP"];

/// Server `state` values, as HAProxy's exporter emits them. Index 1 is UP.
const SERVER_STATES: [&str; 5] = ["DOWN", "UP", "MAINT", "DRAIN", "NOLB"];

/// The `le` label of each bucket: the bucket bound in seconds, `+Inf` last.
/// A unit test checks it against [`crate::bucket_upper_bound`].
const LE: [&str; BUCKETS] = [
    "0.0005", "0.001", "0.002", "0.004", "0.008", "0.016", "0.032", "0.064", "0.128", "0.256",
    "0.512", "1.024", "2.048", "4.096", "8.192", "16.384", "32.768", "65.536", "+Inf",
];

// HELP texts: HAProxy's own, so dashboards and documentation match.
const HELP_STATUS: &str = "Current status of the service, per state label value.";
const HELP_SESSIONS_CURRENT: &str = "Number of current sessions on the frontend, backend or server";
const HELP_SESSIONS_TOTAL: &str = "Total number of sessions since process started";
const HELP_HTTP_REQUESTS: &str =
    "Total number of HTTP requests processed by this object since the worker process started";
// HAProxy prints the HELP of its first status column (1xx) for the whole family, so we
// do the same: the text names 1xx, the series cover every class via the `code` label.
const HELP_HTTP_RESPONSES: &str = "Total number of HTTP responses with status 100-199 returned by this object since the worker process started";
const HELP_BYTES_IN: &str = "Total number of request bytes since process started";
const HELP_BYTES_OUT: &str = "Total number of response bytes since process started";
const HELP_WEIGHT: &str =
    "Server's effective weight, or sum of active servers' effective weights for a backend";
const HELP_ACTIVE: &str = "Total number of active UP servers with a non-zero weight";
const HELP_SESSION_RATE: &str = "Total number of sessions processed by this object over the last second (sessions for listeners/frontends, requests for backends/servers)";
const HELP_BACKUP: &str = "Total number of backup UP servers with a non-zero weight";

/// Which proxy a series belongs to: the `proxy` label, plus `server` for servers.
#[derive(Clone, Copy)]
struct Row<'a> {
    proxy: &'a str,
    server: Option<&'a str>,
}

/// The two kinds of proxy that carry the same traffic families.
#[derive(Clone, Copy)]
enum Kind {
    Backend,
    Server,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Backend => "backend",
            Kind::Server => "server",
        }
    }
}

impl Snapshot {
    /// Appends the whole snapshot to `out` in Prometheus text format 0.0.4.
    ///
    /// Every family gets one `# HELP` and one `# TYPE` line, followed by its samples.
    /// Families and series come in a fixed order, so the output of two equal snapshots is
    /// byte-identical. Label values are escaped (`\\`, `\"`, `\n`), so any proxy or
    /// server name yields valid output. Reuse `out` between scrapes with `clear()`.
    pub fn prometheus(&self, out: &mut String) {
        process(self, out);
        frontends(self, out);
        backends(self, out);
        servers(self, out);
    }
}

fn process(snap: &Snapshot, out: &mut String) {
    let current = snap
        .frontends
        .iter()
        .fold(0i64, |a, f| a.wrapping_add(f.connections_current));
    let connections = snap
        .frontends
        .iter()
        .fold(0u64, |a, f| a.wrapping_add(f.connections_total));
    let requests = snap
        .frontends
        .iter()
        .fold(0u64, |a, f| a.wrapping_add(f.requests_total));

    plain(
        out,
        "haproxy_process_nbthread",
        "gauge",
        "Number of started threads (global.nbthread)",
        snap.threads,
    );
    plain(
        out,
        "haproxy_process_uptime_seconds",
        "gauge",
        "How long ago this worker process was started (seconds)",
        snap.taken_at_ms / 1_000,
    );
    plain(
        out,
        "haproxy_process_current_connections",
        "gauge",
        "Current number of connections on this worker process",
        current,
    );
    plain(
        out,
        "haproxy_process_connections_total",
        "counter",
        "Total number of connections on this worker process since started",
        connections,
    );
    plain(
        out,
        "haproxy_process_requests_total",
        "counter",
        "Total number of requests on this worker process since started",
        requests,
    );
}

fn frontends(snap: &Snapshot, out: &mut String) {
    scalar(
        out,
        "haproxy_frontend_current_sessions",
        "gauge",
        HELP_SESSIONS_CURRENT,
        fe_rows(snap).map(|(r, f)| (r, f.connections_current)),
    );
    scalar(
        out,
        "haproxy_frontend_sessions_total",
        "counter",
        HELP_SESSIONS_TOTAL,
        fe_rows(snap).map(|(r, f)| (r, f.connections_total)),
    );
    scalar(
        out,
        "haproxy_frontend_connections_total",
        "counter",
        "Total number of new connections accepted on this frontend since the worker process started",
        fe_rows(snap).map(|(r, f)| (r, f.connections_total)),
    );
    scalar(
        out,
        "haproxy_frontend_http_requests_total",
        "counter",
        HELP_HTTP_REQUESTS,
        fe_rows(snap).map(|(r, f)| (r, f.requests_total)),
    );
    codes(
        out,
        "haproxy_frontend_http_responses_total",
        HELP_HTTP_RESPONSES,
        fe_rows(snap).map(|(r, f)| (r, &f.responses)),
    );
    scalar(
        out,
        "haproxy_frontend_bytes_in_total",
        "counter",
        HELP_BYTES_IN,
        fe_rows(snap).map(|(r, f)| (r, f.bytes_in)),
    );
    scalar(
        out,
        "haproxy_frontend_bytes_out_total",
        "counter",
        HELP_BYTES_OUT,
        fe_rows(snap).map(|(r, f)| (r, f.bytes_out)),
    );
    scalar(
        out,
        "haproxy_frontend_requests_denied_total",
        "counter",
        "Total number of denied requests since process started",
        fe_rows(snap).map(|(r, f)| (r, f.denied)),
    );
    scalar(
        out,
        "haproxy_frontend_request_errors_total",
        "counter",
        "Total number of invalid requests since process started",
        fe_rows(snap).map(|(r, f)| (r, f.errors)),
    );
    // HAProxy's `current_session_rate`: our connections are its sessions on a frontend.
    scalar(
        out,
        "haproxy_frontend_current_session_rate",
        "gauge",
        HELP_SESSION_RATE,
        fe_rows(snap).map(|(r, f)| (r, f.connections_rate)),
    );
    // HAProxy has no family for the HTTP request rate of a frontend (`req_rate` has no
    // alt_name), so it keeps our name.
    scalar(
        out,
        "uniproxy_frontend_http_requests_rate",
        "gauge",
        "Requests per second over the last second.",
        fe_rows(snap).map(|(r, f)| (r, f.requests_rate)),
    );
}

fn backends(snap: &Snapshot, out: &mut String) {
    traffic_families(out, Kind::Backend, || {
        be_rows(snap).map(|(r, b)| (r, &b.traffic))
    });
    // HAProxy's backend status is UP when some usable server has a weight, or when the
    // backend has no servers at all.
    states(
        out,
        "haproxy_backend_status",
        HELP_STATUS,
        &BACKEND_STATES,
        be_rows(snap).map(|(r, b)| (r, usize::from(backend_up(b)))),
    );
    scalar(
        out,
        "haproxy_backend_active_servers",
        "gauge",
        HELP_ACTIVE,
        be_rows(snap).map(|(r, b)| (r, b.servers_active)),
    );
    scalar(
        out,
        "haproxy_backend_backup_servers",
        "gauge",
        HELP_BACKUP,
        be_rows(snap).map(|(r, b)| (r, b.servers_backup)),
    );
    scalar(
        out,
        "haproxy_backend_weight",
        "gauge",
        HELP_WEIGHT,
        be_rows(snap).map(|(r, b)| (r, b.weight)),
    );
}

/// The index in [`SERVER_STATES`] of the status of a server, matching HAProxy's
/// `promex_srv_status`: MAINT wins over health checks; NOLB and DRAIN apply only while up.
fn server_state_index(s: &ServerStats) -> usize {
    match s.admin {
        Admin::Maint => 2,
        _ if s.up && s.stopping => 4,
        Admin::Drain if s.up => 3,
        _ if s.up => 1,
        _ => 0,
    }
}

fn servers(snap: &Snapshot, out: &mut String) {
    traffic_families(out, Kind::Server, || {
        srv_rows(snap).map(|(r, s)| (r, &s.traffic))
    });
    states(
        out,
        "haproxy_server_status",
        HELP_STATUS,
        &SERVER_STATES,
        srv_rows(snap).map(|(r, s)| (r, server_state_index(s))),
    );
    scalar(
        out,
        "haproxy_server_weight",
        "gauge",
        HELP_WEIGHT,
        srv_rows(snap).map(|(r, s)| (r, s.weight)),
    );
    // HAProxy reports a server as "active" unless it is a backup server.
    scalar(
        out,
        "haproxy_server_active",
        "gauge",
        HELP_ACTIVE,
        srv_rows(snap).map(|(r, s)| (r, u8::from(!s.backup))),
    );
    scalar(
        out,
        "haproxy_server_backup",
        "gauge",
        HELP_BACKUP,
        srv_rows(snap).map(|(r, s)| (r, u8::from(s.backup))),
    );
    scalar(
        out,
        "haproxy_server_check_failures_total",
        "counter",
        "Total number of failed individual health checks per server/backend, since the worker process started",
        srv_rows(snap).map(|(r, s)| (r, s.check_failures)),
    );
    scalar(
        out,
        "haproxy_server_check_up_down_total",
        "counter",
        "Total number of failed checks causing UP to DOWN server transitions, per server/backend, since the worker process started",
        srv_rows(snap).map(|(r, s)| (r, s.down_transitions)),
    );
    scalar(
        out,
        "haproxy_server_check_last_change_seconds",
        "gauge",
        "How long ago the last server state changed, in seconds",
        srv_rows(snap).map(|(r, s)| (r, s.last_change_secs)),
    );
}

/// The traffic families shared by backends and servers, under `haproxy_{kind}_*` names
/// with HAProxy's HELP texts. Histograms and rates keep `uniproxy_{kind}_*` names.
///
/// `rows` is called once per family, so it must be cheap to call again.
fn traffic_families<'a, I, F>(out: &mut String, kind: Kind, rows: F)
where
    F: Fn() -> I,
    I: Iterator<Item = (Row<'a>, &'a Traffic)>,
{
    let hap = |s: &str| format!("haproxy_{}_{s}", kind.name());
    let uni = |s: &str| format!("uniproxy_{}_{s}", kind.name());

    scalar(
        out,
        &hap("current_sessions"),
        "gauge",
        HELP_SESSIONS_CURRENT,
        rows().map(|(r, t)| (r, t.sessions_current)),
    );
    scalar(
        out,
        &hap("sessions_total"),
        "counter",
        HELP_SESSIONS_TOTAL,
        rows().map(|(r, t)| (r, t.sessions_total)),
    );
    scalar(
        out,
        &hap("http_requests_total"),
        "counter",
        HELP_HTTP_REQUESTS,
        rows().map(|(r, t)| (r, t.requests_total)),
    );
    codes(
        out,
        &hap("http_responses_total"),
        HELP_HTTP_RESPONSES,
        rows().map(|(r, t)| (r, &t.responses)),
    );
    scalar(
        out,
        &hap("bytes_in_total"),
        "counter",
        HELP_BYTES_IN,
        rows().map(|(r, t)| (r, t.bytes_in)),
    );
    scalar(
        out,
        &hap("bytes_out_total"),
        "counter",
        HELP_BYTES_OUT,
        rows().map(|(r, t)| (r, t.bytes_out)),
    );
    scalar(
        out,
        &hap("connection_errors_total"),
        "counter",
        "Total number of failed connections to server since the worker process started",
        rows().map(|(r, t)| (r, t.connect_errors)),
    );
    scalar(
        out,
        &hap("response_errors_total"),
        "counter",
        "Total number of invalid responses since the worker process started",
        rows().map(|(r, t)| (r, t.response_errors)),
    );
    scalar(
        out,
        &hap("client_aborts_total"),
        "counter",
        "Total number of requests or connections aborted by the client since the worker process started",
        rows().map(|(r, t)| (r, t.client_aborts)),
    );
    scalar(
        out,
        &hap("server_aborts_total"),
        "counter",
        "Total number of requests or connections aborted by the server since the worker process started",
        rows().map(|(r, t)| (r, t.server_aborts)),
    );
    scalar(
        out,
        &hap("retry_warnings_total"),
        "counter",
        "Total number of server connection retries since the worker process started",
        rows().map(|(r, t)| (r, t.retries)),
    );
    // HAProxy exports averages in seconds. The HELP text is HAProxy's, but our value is
    // the mean over all observations since start, not over the last 1024.
    scalar(
        out,
        &hap("connect_time_average_seconds"),
        "gauge",
        "Avg. connect time for last 1024 successful connections.",
        rows().map(|(r, t)| (r, average_secs(&t.connect_time))),
    );
    scalar(
        out,
        &hap("response_time_average_seconds"),
        "gauge",
        "Avg. response time for last 1024 successful connections.",
        rows().map(|(r, t)| (r, average_secs(&t.response_time))),
    );
    scalar(
        out,
        &hap("total_time_average_seconds"),
        "gauge",
        "Avg. total time for last 1024 successful connections.",
        rows().map(|(r, t)| (r, average_secs(&t.total_time))),
    );
    // For backends and servers HAProxy counts requests as sessions, so its
    // `current_session_rate` is the request rate we have.
    scalar(
        out,
        &hap("current_session_rate"),
        "gauge",
        HELP_SESSION_RATE,
        rows().map(|(r, t)| (r, t.requests_rate)),
    );
    histograms(
        out,
        &uni("connect_time_seconds"),
        "Time to connect.",
        rows().map(|(r, t)| (r, &t.connect_time)),
    );
    histograms(
        out,
        &uni("response_time_seconds"),
        "Time from request to first response byte.",
        rows().map(|(r, t)| (r, &t.response_time)),
    );
    histograms(
        out,
        &uni("total_time_seconds"),
        "Total time of a request or session.",
        rows().map(|(r, t)| (r, &t.total_time)),
    );
}

fn fe_rows(snap: &Snapshot) -> impl Iterator<Item = (Row<'_>, &FrontendStats)> {
    snap.frontends.iter().map(|f| {
        (
            Row {
                proxy: &f.name,
                server: None,
            },
            f,
        )
    })
}

fn be_rows(snap: &Snapshot) -> impl Iterator<Item = (Row<'_>, &BackendStats)> {
    snap.backends.iter().map(|b| {
        (
            Row {
                proxy: &b.name,
                server: None,
            },
            b,
        )
    })
}

fn srv_rows(snap: &Snapshot) -> impl Iterator<Item = (Row<'_>, &ServerStats)> {
    snap.servers.iter().map(|s| {
        (
            Row {
                proxy: &s.backend,
                server: Some(&s.name),
            },
            s,
        )
    })
}

/// HAProxy's backend status rule: UP when some usable server has a weight, or when the
/// backend has no servers.
fn backend_up(b: &BackendStats) -> bool {
    b.servers == 0 || b.weight > 0
}

/// Mean latency in seconds, or 0 with no observations (as HAProxy reports it).
fn average_secs(h: &Histogram) -> f64 {
    let n = h.count();
    if n == 0 {
        0.0
    } else {
        h.sum_us() as f64 / n as f64 / 1e6
    }
}

/// Writes `# HELP` and `# TYPE` for one family.
fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
}

/// Writes one sample line: `name{labels} value`. Label values are escaped.
fn sample<V: Display>(out: &mut String, name: &str, suffix: &str, labels: &[Pair<'_>], value: V) {
    out.push_str(name);
    out.push_str(suffix);
    if !labels.is_empty() {
        out.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(k);
            out.push_str("=\"");
            escape_label_value(out, v);
            out.push('"');
        }
        out.push('}');
    }
    out.push(' ');
    // Formatting into a String cannot fail.
    let _ = write!(out, "{value}");
    out.push('\n');
}

/// A sample for a row: its `proxy` and `server` labels, then `extra` if any.
fn row_sample<V: Display>(
    out: &mut String,
    name: &str,
    suffix: &str,
    row: Row<'_>,
    extra: Option<Pair<'_>>,
    value: V,
) {
    let mut labels: [Pair<'_>; 4] = [("", ""); 4];
    let mut n = 0;
    labels[n] = ("proxy", row.proxy);
    n += 1;
    if let Some(s) = row.server {
        labels[n] = ("server", s);
        n += 1;
    }
    if let Some(e) = extra {
        labels[n] = e;
        n += 1;
    }
    sample(out, name, suffix, &labels[..n], value);
}

/// Escapes a label value per the exposition format: backslash, double quote, newline.
/// Those are ASCII, so slicing at their positions keeps the UTF-8 valid.
fn escape_label_value(out: &mut String, v: &str) {
    let mut from = 0;
    for (i, b) in v.bytes().enumerate() {
        let esc = match b {
            b'\\' => "\\\\",
            b'"' => "\\\"",
            b'\n' => "\\n",
            _ => continue,
        };
        out.push_str(&v[from..i]);
        out.push_str(esc);
        from = i + 1;
    }
    out.push_str(&v[from..]);
}

/// A family with no labels and one sample.
fn plain<V: Display>(out: &mut String, name: &str, kind: &str, help: &str, value: V) {
    header(out, name, kind, help);
    sample(out, name, "", &[], value);
}

/// A family with one sample per row.
fn scalar<'a, V: Display>(
    out: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    rows: impl Iterator<Item = (Row<'a>, V)>,
) {
    header(out, name, kind, help);
    for (row, v) in rows {
        row_sample(out, name, "", row, None, v);
    }
}

/// A counter family with a `code` label per HTTP status class.
fn codes<'a>(
    out: &mut String,
    name: &str,
    help: &str,
    rows: impl Iterator<Item = (Row<'a>, &'a [u64; HTTP_CLASSES])>,
) {
    header(out, name, "counter", help);
    for (row, classes) in rows {
        for (&code, &n) in CLASS_CODES.iter().zip(classes.iter()) {
            row_sample(out, name, "", row, Some(("code", code)), n);
        }
    }
}

/// A gauge family with one series per `state`: 1 for the current state, 0 otherwise.
/// `rows` yields the index of the current state in `states`.
fn states<'a>(
    out: &mut String,
    name: &str,
    help: &str,
    states: &[&str],
    rows: impl Iterator<Item = (Row<'a>, usize)>,
) {
    header(out, name, "gauge", help);
    for (row, current) in rows {
        for (i, &state) in states.iter().enumerate() {
            row_sample(
                out,
                name,
                "",
                row,
                Some(("state", state)),
                u8::from(i == current),
            );
        }
    }
}

/// A histogram family: cumulative `_bucket{le}` series, then `_sum` in seconds and `_count`.
fn histograms<'a>(
    out: &mut String,
    name: &str,
    help: &str,
    rows: impl Iterator<Item = (Row<'a>, &'a Histogram)>,
) {
    header(out, name, "histogram", help);
    for (row, h) in rows {
        let mut cumulative = 0u64;
        for (&le, &c) in LE.iter().zip(h.buckets().iter()) {
            cumulative += c;
            row_sample(out, name, "_bucket", row, Some(("le", le)), cumulative);
        }
        row_sample(out, name, "_sum", row, None, h.sum_us() as f64 / 1e6);
        row_sample(out, name, "_count", row, None, cumulative);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hist::bucket_upper_bound;
    use std::time::Duration;

    #[test]
    fn le_labels_match_bucket_bounds() {
        for (i, le) in LE.iter().enumerate() {
            let want = match bucket_upper_bound(i) {
                Some(d) => format!("{}", d.as_secs_f64()),
                None => "+Inf".to_string(),
            };
            assert_eq!(*le, want, "bucket {i}");
        }
    }

    #[test]
    fn escapes_backslash_quote_and_newline_only() {
        let mut s = String::new();
        escape_label_value(&mut s, "a\\b\"c\nd\u{e9}}{,=");
        assert_eq!(s, "a\\\\b\\\"c\\nd\u{e9}}{,=");
        let mut s = String::new();
        escape_label_value(&mut s, "");
        assert_eq!(s, "");
    }

    #[test]
    fn average_is_zero_without_observations() {
        let mut h = Histogram::new();
        assert_eq!(average_secs(&h), 0.0);
        h.record(Duration::from_millis(1));
        h.record(Duration::from_millis(3));
        assert!((average_secs(&h) - 0.002).abs() < 1e-12);
    }
}
