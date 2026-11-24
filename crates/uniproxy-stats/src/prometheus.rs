//! Prometheus text exposition format 0.0.4.
//!
//! Names follow the structure of HAProxy's promex exporter (`haproxy_frontend_*`,
//! `haproxy_backend_*`, `haproxy_server_*`, with `proxy` and `server` labels and
//! `code` for HTTP response classes), under our own `uniproxy_` prefix.
//! Histograms use `le` buckets in seconds with cumulative counts.

use std::fmt::{Display, Write as _};

use crate::hist::{BUCKETS, Histogram, bucket_upper_bound};
use crate::snapshot::{FrontendStats, HTTP_CLASSES, ServerStats, Snapshot, Traffic};

/// Label pairs of one series.
type Labels<'a> = Vec<(&'static str, &'a str)>;

const CLASS_CODES: [&str; HTTP_CLASSES] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];

impl Snapshot {
    /// Appends the whole snapshot to `out` in Prometheus text format 0.0.4.
    ///
    /// Every family gets `# HELP` and `# TYPE` lines once. Label values are escaped
    /// (`\\`, `\"`, `\n`), so any site name yields valid output.
    pub fn prometheus(&self, out: &mut String) {
        frontends(self, out);
        backends(self, out);
        servers(self, out);
    }
}

fn frontends(snap: &Snapshot, out: &mut String) {
    let rows: Vec<(Labels<'_>, &FrontendStats)> = snap
        .frontends
        .iter()
        .map(|f| (vec![("proxy", f.name.as_str())], f))
        .collect();
    scalar(
        out,
        "uniproxy_frontend_connections_total",
        "counter",
        "Connections accepted by the frontend.",
        &rows,
        |f| f.connections_total,
    );
    scalar(
        out,
        "uniproxy_frontend_current_connections",
        "gauge",
        "Connections open now on the frontend.",
        &rows,
        |f| f.connections_current,
    );
    scalar(
        out,
        "uniproxy_frontend_http_requests_total",
        "counter",
        "Requests received by the frontend.",
        &rows,
        |f| f.requests_total,
    );
    let responses: Vec<(Labels<'_>, &[u64; HTTP_CLASSES])> = rows
        .iter()
        .zip(&snap.frontends)
        .map(|((l, _), f)| (l.clone(), &f.responses))
        .collect();
    responses_family(
        out,
        "uniproxy_frontend_http_responses_total",
        "Responses sent by the frontend, by status class.",
        &responses,
    );
    scalar(
        out,
        "uniproxy_frontend_bytes_in_total",
        "counter",
        "Request bytes received from clients.",
        &rows,
        |f| f.bytes_in,
    );
    scalar(
        out,
        "uniproxy_frontend_bytes_out_total",
        "counter",
        "Response bytes sent to clients.",
        &rows,
        |f| f.bytes_out,
    );
    scalar(
        out,
        "uniproxy_frontend_requests_denied_total",
        "counter",
        "Requests refused by a rule.",
        &rows,
        |f| f.denied,
    );
    scalar(
        out,
        "uniproxy_frontend_request_errors_total",
        "counter",
        "Requests that failed to parse or were aborted.",
        &rows,
        |f| f.errors,
    );
    scalar(
        out,
        "uniproxy_frontend_connections_rate",
        "gauge",
        "Connections per second over the last second.",
        &rows,
        |f| f.connections_rate,
    );
    scalar(
        out,
        "uniproxy_frontend_http_requests_rate",
        "gauge",
        "Requests per second over the last second.",
        &rows,
        |f| f.requests_rate,
    );
}

fn backends(snap: &Snapshot, out: &mut String) {
    let rows: Vec<(Labels<'_>, &Traffic)> = snap
        .backends
        .iter()
        .map(|b| (vec![("proxy", b.name.as_str())], &b.traffic))
        .collect();
    traffic_families(out, "backend", &rows);

    let status: Vec<(Labels<'_>, bool)> = snap
        .backends
        .iter()
        .map(|b| (vec![("proxy", b.name.as_str())], b.is_up()))
        .collect();
    status_family(
        out,
        "uniproxy_backend_status",
        "Backend status, one series per state, 1 for the current state.",
        &status,
    );
}

fn servers(snap: &Snapshot, out: &mut String) {
    let rows: Vec<(Labels<'_>, &ServerStats)> = snap
        .servers
        .iter()
        .map(|s| {
            (
                vec![("proxy", s.backend.as_str()), ("server", s.name.as_str())],
                s,
            )
        })
        .collect();
    let traffic: Vec<(Labels<'_>, &Traffic)> =
        rows.iter().map(|(l, s)| (l.clone(), &s.traffic)).collect();
    traffic_families(out, "server", &traffic);

    let status: Vec<(Labels<'_>, bool)> = rows.iter().map(|(l, s)| (l.clone(), s.up)).collect();
    status_family(
        out,
        "uniproxy_server_status",
        "Server status, one series per state, 1 for the current state.",
        &status,
    );
    scalar(
        out,
        "uniproxy_server_weight",
        "gauge",
        "Effective weight of the server.",
        &rows,
        |s| s.weight,
    );
    scalar(
        out,
        "uniproxy_server_backup",
        "gauge",
        "1 if the server is a backup server.",
        &rows,
        |s| u8::from(s.backup),
    );
    scalar(
        out,
        "uniproxy_server_check_failures_total",
        "counter",
        "Failed health checks.",
        &rows,
        |s| s.check_failures,
    );
    scalar(
        out,
        "uniproxy_server_down_transitions_total",
        "counter",
        "Transitions from up to down.",
        &rows,
        |s| s.down_transitions,
    );
    scalar(
        out,
        "uniproxy_server_last_status_change_seconds",
        "gauge",
        "Seconds since the last up/down change.",
        &rows,
        |s| s.last_change_secs,
    );
}

/// Emits the traffic families for `backend` or `server` (`kind`).
fn traffic_families(out: &mut String, kind: &str, rows: &[(Labels<'_>, &Traffic)]) {
    let name = |suffix: &str| format!("uniproxy_{kind}_{suffix}");
    let (sessions_help, requests_help) = if kind == "backend" {
        (
            "Sessions started on the backend.",
            "Requests forwarded by the backend.",
        )
    } else {
        (
            "Sessions started on the server.",
            "Requests forwarded to the server.",
        )
    };
    scalar(
        out,
        &name("sessions_total"),
        "counter",
        sessions_help,
        rows,
        |t| t.sessions_total,
    );
    scalar(
        out,
        &name("current_sessions"),
        "gauge",
        "Sessions open now.",
        rows,
        |t| t.sessions_current,
    );
    scalar(
        out,
        &name("http_requests_total"),
        "counter",
        requests_help,
        rows,
        |t| t.requests_total,
    );
    let responses: Vec<(Labels<'_>, &[u64; HTTP_CLASSES])> = rows
        .iter()
        .map(|(l, t)| (l.clone(), &t.responses))
        .collect();
    responses_family(
        out,
        &name("http_responses_total"),
        "Responses by status class.",
        &responses,
    );
    scalar(
        out,
        &name("bytes_in_total"),
        "counter",
        "Request bytes received from clients.",
        rows,
        |t| t.bytes_in,
    );
    scalar(
        out,
        &name("bytes_out_total"),
        "counter",
        "Response bytes sent to clients.",
        rows,
        |t| t.bytes_out,
    );
    scalar(
        out,
        &name("connection_errors_total"),
        "counter",
        "Failed connection attempts.",
        rows,
        |t| t.connect_errors,
    );
    scalar(
        out,
        &name("response_errors_total"),
        "counter",
        "Failed responses.",
        rows,
        |t| t.response_errors,
    );
    scalar(
        out,
        &name("retries_total"),
        "counter",
        "Retried connections.",
        rows,
        |t| t.retries,
    );
    scalar(
        out,
        &name("http_requests_rate"),
        "gauge",
        "Requests per second over the last second.",
        rows,
        |t| t.requests_rate,
    );
    let connect: Vec<(Labels<'_>, &Histogram)> = rows
        .iter()
        .map(|(l, t)| (l.clone(), &t.connect_time))
        .collect();
    histogram_family(
        out,
        &name("connect_time_seconds"),
        "Time to connect.",
        &connect,
    );
    let response: Vec<(Labels<'_>, &Histogram)> = rows
        .iter()
        .map(|(l, t)| (l.clone(), &t.response_time))
        .collect();
    histogram_family(
        out,
        &name("response_time_seconds"),
        "Time from request to first response byte.",
        &response,
    );
    let total: Vec<(Labels<'_>, &Histogram)> = rows
        .iter()
        .map(|(l, t)| (l.clone(), &t.total_time))
        .collect();
    histogram_family(
        out,
        &name("total_time_seconds"),
        "Total time of a request or session.",
        &total,
    );
}

/// Writes `# HELP` and `# TYPE` for one family.
fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// Writes one sample line. Label values are escaped; `value` is written as-is.
fn sample(out: &mut String, name: &str, labels: &[(&str, &str)], value: impl Display) {
    out.push_str(name);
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
    let _ = writeln!(out, " {value}");
}

/// Escapes a label value per the exposition format: backslash, double quote, newline.
fn escape_label_value(out: &mut String, v: &str) {
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

/// One family with one sample per row.
fn scalar<T, V: Display>(
    out: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    rows: &[(Labels<'_>, &T)],
    get: impl Fn(&T) -> V,
) {
    header(out, name, kind, help);
    for (labels, obj) in rows {
        sample(out, name, labels, get(obj));
    }
}

/// The `code` label family for HTTP response classes.
fn responses_family(
    out: &mut String,
    name: &str,
    help: &str,
    rows: &[(Labels<'_>, &[u64; HTTP_CLASSES])],
) {
    header(out, name, "counter", help);
    for (labels, classes) in rows {
        for (code, n) in CLASS_CODES.iter().zip(classes.iter()) {
            let mut l = labels.clone();
            l.push(("code", *code));
            sample(out, name, &l, n);
        }
    }
}

/// One gauge series per state (`UP`, `DOWN`): 1 for the current state, 0 otherwise.
fn status_family(out: &mut String, name: &str, help: &str, rows: &[(Labels<'_>, bool)]) {
    header(out, name, "gauge", help);
    for (labels, up) in rows {
        for (state, on) in [("UP", *up), ("DOWN", !*up)] {
            let mut l = labels.clone();
            l.push(("state", state));
            sample(out, name, &l, u8::from(on));
        }
    }
}

/// Histogram family: cumulative `_bucket{le}` series, then `_sum` in seconds and `_count`.
fn histogram_family(out: &mut String, name: &str, help: &str, rows: &[(Labels<'_>, &Histogram)]) {
    header(out, name, "histogram", help);
    let bucket_name = format!("{name}_bucket");
    for (labels, h) in rows {
        let mut cumulative = 0u64;
        for i in 0..BUCKETS {
            cumulative += h.buckets()[i];
            let le = match bucket_upper_bound(i) {
                Some(d) => format!("{}", d.as_secs_f64()),
                None => "+Inf".to_string(),
            };
            let mut l = labels.clone();
            l.push(("le", le.as_str()));
            sample(out, &bucket_name, &l, cumulative);
        }
        sample(out, &format!("{name}_sum"), labels, h.sum_us() as f64 / 1e6);
        sample(out, &format!("{name}_count"), labels, cumulative);
    }
}
