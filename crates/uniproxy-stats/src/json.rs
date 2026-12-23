//! JSON rendering for the web UI and tooling. Built with `serde_json`, so strings are
//! escaped correctly for any name.

use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::hist::{Histogram, bucket_upper_bound};
use crate::snapshot::{BackendStats, FrontendStats, HTTP_CLASSES, ServerStats, Snapshot, Traffic};

const CLASS_CODES: [&str; HTTP_CLASSES] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];

impl Snapshot {
    /// Serializes the snapshot to compact JSON.
    ///
    /// Shape: `{taken_at_ms, threads, frontends: [...], backends: [...], servers: [...]}`.
    /// Histograms carry `count`, `sum_seconds`, `mean_ms`, `p50_ms`, `p90_ms`, `p99_ms`
    /// and per-bucket counts (`buckets`, not cumulative, `le` in seconds).
    pub fn to_json(&self) -> String {
        let value = json!({
            "taken_at_ms": self.taken_at_ms,
            "threads": self.threads,
            "frontends": self.frontends.iter().map(frontend_value).collect::<Vec<_>>(),
            "backends": self.backends.iter().map(backend_value).collect::<Vec<_>>(),
            "servers": self.servers.iter().map(server_value).collect::<Vec<_>>(),
        });
        serde_json::to_string(&value).expect("serializing a serde_json::Value cannot fail")
    }
}

fn responses_value(classes: &[u64; HTTP_CLASSES]) -> Value {
    Value::Object(
        CLASS_CODES
            .iter()
            .zip(classes.iter())
            .map(|(code, n)| ((*code).to_string(), json!(n)))
            .collect(),
    )
}

fn frontend_value(f: &FrontendStats) -> Value {
    json!({
        "name": f.name.as_str(),
        "connections_total": f.connections_total,
        "connections_current": f.connections_current,
        "requests_total": f.requests_total,
        "bytes_in": f.bytes_in,
        "bytes_out": f.bytes_out,
        "responses": responses_value(&f.responses),
        "denied": f.denied,
        "errors": f.errors,
        "connections_rate": f.connections_rate,
        "requests_rate": f.requests_rate,
    })
}

fn backend_value(b: &BackendStats) -> Value {
    let mut m = Map::new();
    m.insert("name".into(), json!(b.name.as_str()));
    m.insert(
        "status".into(),
        json!(if b.is_up() { "UP" } else { "DOWN" }),
    );
    m.insert("servers".into(), json!(b.servers));
    m.insert("servers_up".into(), json!(b.servers_up));
    traffic_fields(&b.traffic, &mut m);
    Value::Object(m)
}

fn server_value(s: &ServerStats) -> Value {
    let mut m = Map::new();
    m.insert("backend".into(), json!(s.backend.as_str()));
    m.insert("name".into(), json!(s.name.as_str()));
    m.insert("status".into(), json!(if s.up { "UP" } else { "DOWN" }));
    m.insert("up".into(), json!(s.up));
    m.insert("weight".into(), json!(s.weight));
    m.insert("backup".into(), json!(s.backup));
    m.insert("check_failures".into(), json!(s.check_failures));
    m.insert("down_transitions".into(), json!(s.down_transitions));
    m.insert("last_change_secs".into(), json!(s.last_change_secs));
    traffic_fields(&s.traffic, &mut m);
    Value::Object(m)
}

fn traffic_fields(t: &Traffic, m: &mut Map<String, Value>) {
    m.insert("sessions_total".into(), json!(t.sessions_total));
    m.insert("sessions_current".into(), json!(t.sessions_current));
    m.insert("requests_total".into(), json!(t.requests_total));
    m.insert("bytes_in".into(), json!(t.bytes_in));
    m.insert("bytes_out".into(), json!(t.bytes_out));
    m.insert("responses".into(), responses_value(&t.responses));
    m.insert("connect_errors".into(), json!(t.connect_errors));
    m.insert("response_errors".into(), json!(t.response_errors));
    m.insert("client_aborts".into(), json!(t.client_aborts));
    m.insert("server_aborts".into(), json!(t.server_aborts));
    m.insert("retries".into(), json!(t.retries));
    m.insert("requests_rate".into(), json!(t.requests_rate));
    m.insert("connect_time".into(), histogram_value(&t.connect_time));
    m.insert("response_time".into(), histogram_value(&t.response_time));
    m.insert("total_time".into(), histogram_value(&t.total_time));
}

fn ms(d: Option<Duration>) -> Value {
    json!(d.map(|d| d.as_secs_f64() * 1_000.0))
}

fn histogram_value(h: &Histogram) -> Value {
    let buckets: Vec<Value> = h
        .buckets()
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let le = match bucket_upper_bound(i) {
                Some(d) => json!(d.as_secs_f64()),
                None => json!("+Inf"),
            };
            json!({ "le": le, "count": n })
        })
        .collect();
    json!({
        "count": h.count(),
        "sum_seconds": h.sum_us() as f64 / 1e6,
        "mean_ms": ms(h.mean()),
        "p50_ms": ms(h.quantile(0.5)),
        "p90_ms": ms(h.quantile(0.9)),
        "p99_ms": ms(h.quantile(0.99)),
        "buckets": buckets,
    })
}
