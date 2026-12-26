//! Output formats: Prometheus text 0.0.4 (checked by a strict parser written here,
//! with negative tests), JSON (parsed back), CSV.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use uniproxy_stats::{Admin, RegistryBuilder, ServerState, Snapshot};

/// A Prometheus sample line, parsed.
#[derive(Debug, Clone, PartialEq)]
struct Sample {
    name: String,
    labels: Vec<(String, String)>,
    value: f64,
}

/// A validated document: its samples, and the TYPE of every family it declares.
#[derive(Debug)]
struct Doc {
    samples: Vec<Sample>,
    types: BTreeMap<String, String>,
}

fn is_metric_name(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == ':' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn is_label_name(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_value(s: &str) -> Result<f64, String> {
    match s {
        "+Inf" => Ok(f64::INFINITY),
        "-Inf" => Ok(f64::NEG_INFINITY),
        "NaN" => Ok(f64::NAN),
        _ => {
            if s.chars()
                .any(|c| c.is_ascii_alphabetic() && c != 'e' && c != 'E')
            {
                return Err(format!("bad value {s:?}"));
            }
            s.parse::<f64>().map_err(|_| format!("bad value {s:?}"))
        }
    }
}

type Labels = Vec<(String, String)>;

/// Parses `{name="value",...}` starting at the `{`. Returns the labels and the rest.
/// Only `\\`, `\"` and `\n` may follow a backslash in a label value.
fn parse_labels(s: &str) -> Result<(Labels, &str), String> {
    let mut rest = s.strip_prefix('{').ok_or("expected {")?;
    let mut labels = Vec::new();
    if let Some(r) = rest.strip_prefix('}') {
        return Ok((labels, r));
    }
    loop {
        let eq = rest.find('=').ok_or("label without =")?;
        let name = &rest[..eq];
        if !is_label_name(name) {
            return Err(format!("bad label name {name:?}"));
        }
        rest = rest[eq + 1..]
            .strip_prefix('"')
            .ok_or("label value not quoted")?;
        let mut value = String::new();
        let mut chars = rest.char_indices();
        let end = loop {
            match chars.next() {
                None => return Err("unterminated label value".into()),
                Some((i, '"')) => break i,
                Some((_, '\\')) => match chars.next() {
                    Some((_, '\\')) => value.push('\\'),
                    Some((_, '"')) => value.push('"'),
                    Some((_, 'n')) => value.push('\n'),
                    other => return Err(format!("bad escape {other:?}")),
                },
                Some((_, '\n')) => return Err("raw newline in label value".into()),
                Some((_, c)) => value.push(c),
            }
        };
        labels.push((name.to_string(), value));
        rest = &rest[end + 1..];
        if let Some(r) = rest.strip_prefix('}') {
            return Ok((labels, r));
        }
        rest = rest.strip_prefix(',').ok_or("expected , or }")?;
    }
}

/// HELP text: only `\\` and `\n` may be escaped.
fn check_help_text(text: &str) -> Result<(), String> {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') | Some('n') => {}
                other => return Err(format!("bad HELP escape {other:?}")),
            }
        }
    }
    Ok(())
}

/// The family a sample name belongs to, and the suffix it carries.
fn family_of<'a>(
    name: &'a str,
    types: &BTreeMap<String, String>,
) -> Option<(&'a str, &'static str)> {
    if types.contains_key(name) {
        return Some((name, ""));
    }
    ["_bucket", "_sum", "_count"].into_iter().find_map(|suf| {
        let base = name.strip_suffix(suf)?;
        (types.get(base).map(String::as_str) == Some("histogram")).then_some((base, suf))
    })
}

/// Validates a whole exposition document, strictly, and returns it.
///
/// Rules: no blank lines, no comments other than HELP and TYPE; every family has exactly
/// one HELP followed by one TYPE, both before its first sample; families are contiguous;
/// counters end in `_total`; histogram samples are `_bucket` (with `le`), `_sum` or
/// `_count`; no two samples share a name and label set; no timestamps.
fn validate_doc(text: &str) -> Result<Doc, String> {
    let mut doc = Doc {
        samples: Vec::new(),
        types: BTreeMap::new(),
    };
    if text.is_empty() {
        return Ok(doc);
    }
    if !text.ends_with('\n') {
        return Err("missing final newline".into());
    }
    let body = &text[..text.len() - 1];
    let mut help: HashSet<String> = HashSet::new();
    let mut started: HashSet<String> = HashSet::new();
    let mut current: Option<String> = None;
    let mut series: HashSet<String> = HashSet::new();

    for (no, line) in body.split('\n').enumerate() {
        let err = |m: String| format!("line {}: {m}: {line:?}", no + 1);
        if line.is_empty() {
            return Err(err("blank line".into()));
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, text) = rest.split_once(' ').unwrap_or((rest, ""));
            if !is_metric_name(name) {
                return Err(err("bad HELP name".into()));
            }
            check_help_text(text).map_err(err)?;
            if !help.insert(name.to_string()) {
                return Err(err("duplicate HELP".into()));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest
                .split_once(' ')
                .ok_or_else(|| err("TYPE without kind".into()))?;
            if !is_metric_name(name) {
                return Err(err("bad TYPE name".into()));
            }
            if !["counter", "gauge", "histogram", "summary", "untyped"].contains(&kind) {
                return Err(err(format!("bad TYPE kind {kind:?}")));
            }
            if !help.contains(name) {
                return Err(err("TYPE without a preceding HELP".into()));
            }
            if doc
                .types
                .insert(name.to_string(), kind.to_string())
                .is_some()
            {
                return Err(err("duplicate TYPE".into()));
            }
            continue;
        }
        if line.starts_with('#') {
            return Err(err("unexpected comment".into()));
        }

        let name_end = line
            .find(['{', ' '])
            .ok_or_else(|| err("no value".into()))?;
        let name = &line[..name_end];
        if !is_metric_name(name) {
            return Err(err(format!("bad metric name {name:?}")));
        }
        let (labels, rest) = if line[name_end..].starts_with('{') {
            parse_labels(&line[name_end..]).map_err(err)?
        } else {
            (Vec::new(), &line[name_end..])
        };
        let value_str = rest
            .strip_prefix(' ')
            .ok_or_else(|| err("missing space before value".into()))?;
        if value_str.contains(' ') {
            return Err(err(
                "trailing data after value (timestamps are not emitted)".into(),
            ));
        }
        let value = parse_value(value_str).map_err(err)?;

        let (family, suffix) = if let Some(kind) = doc.types.get(name) {
            if kind == "histogram" {
                return Err(err(
                    "histogram sample without _bucket, _sum or _count".into()
                ));
            }
            (name, "")
        } else {
            family_of(name, &doc.types).ok_or_else(|| err("sample of undeclared family".into()))?
        };
        let kind = doc.types[family].as_str();

        if current.as_deref() != Some(family) {
            if started.contains(family) {
                return Err(err(format!("family {family:?} is not contiguous")));
            }
            started.insert(family.to_string());
            current = Some(family.to_string());
        }
        if kind == "counter" && !name.ends_with("_total") {
            return Err(err("counter without _total suffix".into()));
        }
        let mut seen_names = HashSet::new();
        for (k, _) in &labels {
            if !is_label_name(k) || !seen_names.insert(k.as_str()) {
                return Err(err(format!("bad or repeated label name {k:?}")));
            }
        }
        let has_le = labels.iter().any(|(k, _)| k == "le");
        if (suffix == "_bucket") != has_le {
            return Err(err(
                "le label on a non-bucket sample, or missing on a bucket".into(),
            ));
        }

        let mut sorted = labels.clone();
        sorted.sort();
        if !series.insert(format!("{name}{sorted:?}")) {
            return Err(err("duplicate series".into()));
        }
        doc.samples.push(Sample {
            name: name.to_string(),
            labels,
            value,
        });
    }

    for name in &help {
        if !doc.types.contains_key(name) {
            return Err(format!("HELP for {name:?} without TYPE"));
        }
    }
    check_histograms(&doc.samples, &doc.types)?;
    Ok(doc)
}

/// Validates a whole exposition document; returns its samples.
fn validate(text: &str) -> Result<Vec<Sample>, String> {
    validate_doc(text).map(|d| d.samples)
}

/// Histogram invariants per label set (without `le`): buckets cumulative in `le`
/// order, last bucket `+Inf`, and `+Inf` equals `_count`.
fn check_histograms(samples: &[Sample], types: &BTreeMap<String, String>) -> Result<(), String> {
    for (family, kind) in types {
        if kind != "histogram" {
            continue;
        }
        let key = |s: &Sample| {
            s.labels
                .iter()
                .filter(|(k, _)| k != "le")
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut series: BTreeMap<String, Vec<(f64, f64)>> = BTreeMap::new();
        let mut counts: BTreeMap<String, f64> = BTreeMap::new();
        for s in samples {
            if s.name == format!("{family}_bucket") {
                let le = s
                    .labels
                    .iter()
                    .find(|(k, _)| k == "le")
                    .ok_or("bucket without le")?;
                let le = parse_value(&le.1)?;
                series.entry(key(s)).or_default().push((le, s.value));
            } else if s.name == format!("{family}_count") {
                counts.insert(key(s), s.value);
            }
        }
        for (labels, buckets) in &series {
            for w in buckets.windows(2) {
                if w[0].0 >= w[1].0 {
                    return Err(format!("{family}{{{labels}}}: le not increasing"));
                }
                if w[0].1 > w[1].1 {
                    return Err(format!("{family}{{{labels}}}: buckets not cumulative"));
                }
            }
            let (last_le, inf) = *buckets.last().ok_or("no buckets")?;
            if last_le != f64::INFINITY {
                return Err(format!("{family}{{{labels}}}: last bucket is not +Inf"));
            }
            match counts.get(labels) {
                Some(c) if *c == inf => {}
                other => {
                    return Err(format!(
                        "{family}{{{labels}}}: +Inf {inf} != count {other:?}"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn find<'a>(samples: &'a [Sample], name: &str, want: &[(&str, &str)]) -> Option<&'a Sample> {
    samples.iter().find(|s| {
        s.name == name
            && want
                .iter()
                .all(|(k, v)| s.labels.iter().any(|(lk, lv)| lk == k && lv == v))
    })
}

fn sample_snapshot(site_name: &str) -> Snapshot {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend(site_name);
    let be = b.backend("pool");
    let reg = b.build(2).expect("registry");
    let s1 = reg.add_server(be, "srv-1", false, ServerState::default()).unwrap();
    let t0 = reg.thread(0).expect("claim");
    let t1 = reg.thread(1).expect("claim");
    for i in 0..3u64 {
        let f = t0.frontend(fe);
        f.connection_opened(i);
        f.request(i);
        f.bytes_in(100);
        f.response(200);
        f.response(503);
        let sv = t1.server(&s1);
        sv.request(i);
        sv.response(200);
        sv.connect_time(Duration::from_micros(1_000));
        sv.response_time(Duration::from_micros(3_000));
        sv.total_time(Duration::from_micros(4_000));
    }
    s1.set_state(ServerState { up: false, down_transitions: 1, last_change_ms: 1_000, ..ServerState::default() });
    reg.snapshot(2_000)
}

/// Every family this renderer declares, under HAProxy's names except the `uniproxy_`
/// histograms and the frontend HTTP request rate. A rename anywhere shows up here first.
const FAMILIES: &[(&str, &str)] = &[
    ("haproxy_process_nbthread", "gauge"),
    ("haproxy_process_uptime_seconds", "gauge"),
    ("haproxy_process_current_connections", "gauge"),
    ("haproxy_process_connections_total", "counter"),
    ("haproxy_process_requests_total", "counter"),
    ("haproxy_frontend_current_sessions", "gauge"),
    ("haproxy_frontend_sessions_total", "counter"),
    ("haproxy_frontend_connections_total", "counter"),
    ("haproxy_frontend_http_requests_total", "counter"),
    ("haproxy_frontend_http_responses_total", "counter"),
    ("haproxy_frontend_bytes_in_total", "counter"),
    ("haproxy_frontend_bytes_out_total", "counter"),
    ("haproxy_frontend_requests_denied_total", "counter"),
    ("haproxy_frontend_request_errors_total", "counter"),
    ("haproxy_frontend_current_session_rate", "gauge"),
    ("uniproxy_frontend_http_requests_rate", "gauge"),
    ("haproxy_backend_current_sessions", "gauge"),
    ("haproxy_backend_sessions_total", "counter"),
    ("haproxy_backend_http_requests_total", "counter"),
    ("haproxy_backend_http_responses_total", "counter"),
    ("haproxy_backend_bytes_in_total", "counter"),
    ("haproxy_backend_bytes_out_total", "counter"),
    ("haproxy_backend_connection_errors_total", "counter"),
    ("haproxy_backend_response_errors_total", "counter"),
    ("haproxy_backend_client_aborts_total", "counter"),
    ("haproxy_backend_server_aborts_total", "counter"),
    ("haproxy_backend_retry_warnings_total", "counter"),
    ("haproxy_backend_connect_time_average_seconds", "gauge"),
    ("haproxy_backend_response_time_average_seconds", "gauge"),
    ("haproxy_backend_total_time_average_seconds", "gauge"),
    ("haproxy_backend_current_session_rate", "gauge"),
    ("uniproxy_backend_connect_time_seconds", "histogram"),
    ("uniproxy_backend_response_time_seconds", "histogram"),
    ("uniproxy_backend_total_time_seconds", "histogram"),
    ("haproxy_backend_status", "gauge"),
    ("haproxy_backend_active_servers", "gauge"),
    ("haproxy_backend_backup_servers", "gauge"),
    ("haproxy_backend_weight", "gauge"),
    ("haproxy_server_current_sessions", "gauge"),
    ("haproxy_server_sessions_total", "counter"),
    ("haproxy_server_http_requests_total", "counter"),
    ("haproxy_server_http_responses_total", "counter"),
    ("haproxy_server_bytes_in_total", "counter"),
    ("haproxy_server_bytes_out_total", "counter"),
    ("haproxy_server_connection_errors_total", "counter"),
    ("haproxy_server_response_errors_total", "counter"),
    ("haproxy_server_client_aborts_total", "counter"),
    ("haproxy_server_server_aborts_total", "counter"),
    ("haproxy_server_retry_warnings_total", "counter"),
    ("haproxy_server_connect_time_average_seconds", "gauge"),
    ("haproxy_server_response_time_average_seconds", "gauge"),
    ("haproxy_server_total_time_average_seconds", "gauge"),
    ("haproxy_server_current_session_rate", "gauge"),
    ("uniproxy_server_connect_time_seconds", "histogram"),
    ("uniproxy_server_response_time_seconds", "histogram"),
    ("uniproxy_server_total_time_seconds", "histogram"),
    ("haproxy_server_status", "gauge"),
    ("haproxy_server_weight", "gauge"),
    ("haproxy_server_active", "gauge"),
    ("haproxy_server_backup", "gauge"),
    ("haproxy_server_check_failures_total", "counter"),
    ("haproxy_server_check_up_down_total", "counter"),
    ("haproxy_server_check_last_change_seconds", "gauge"),
];

#[test]
fn prometheus_output_is_valid_exposition() {
    let snap = sample_snapshot("site-a");
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("valid exposition");

    let req = find(
        &samples,
        "haproxy_frontend_http_requests_total",
        &[("proxy", "site-a")],
    )
    .expect("fe requests");
    assert_eq!(req.value, 3.0);
    let r5 = find(
        &samples,
        "haproxy_frontend_http_responses_total",
        &[("proxy", "site-a"), ("code", "5xx")],
    )
    .expect("5xx");
    assert_eq!(r5.value, 3.0);
    let down = find(
        &samples,
        "haproxy_server_status",
        &[("server", "srv-1"), ("state", "DOWN")],
    )
    .expect("status");
    assert_eq!(down.value, 1.0);
    let up = find(
        &samples,
        "haproxy_server_status",
        &[("server", "srv-1"), ("state", "UP")],
    )
    .expect("status");
    assert_eq!(up.value, 0.0);
    assert!(out.contains("# TYPE uniproxy_backend_connect_time_seconds histogram"));
}

#[test]
fn every_family_has_help_and_type_and_haproxy_names() {
    let snap = sample_snapshot("site-a");
    let mut out = String::new();
    snap.prometheus(&mut out);
    let doc = validate_doc(&out).expect("valid");

    let helps: BTreeSet<&str> = out
        .lines()
        .filter_map(|l| l.strip_prefix("# HELP "))
        .filter_map(|l| l.split(' ').next())
        .collect();
    let types: BTreeSet<&str> = doc.types.keys().map(String::as_str).collect();
    assert_eq!(
        helps, types,
        "every family needs exactly one HELP and one TYPE"
    );
    let want: BTreeMap<String, String> = FAMILIES
        .iter()
        .map(|(n, k)| (n.to_string(), k.to_string()))
        .collect();
    assert_eq!(doc.types, want, "family names or types drifted");

    // Each family's samples are one contiguous group, and every counter is `_total`.
    for (name, kind) in &doc.types {
        if kind == "counter" {
            assert!(name.ends_with("_total"), "{name}");
        }
    }
}

#[test]
fn histogram_buckets_cumulative_and_inf_equals_count() {
    let snap = sample_snapshot("site-a");
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("valid");
    // Three observations of 1 ms: all land in the le=0.001 bucket.
    let le1 = find(
        &samples,
        "uniproxy_server_connect_time_seconds_bucket",
        &[("server", "srv-1"), ("le", "0.001")],
    )
    .expect("le=0.001");
    assert_eq!(le1.value, 3.0);
    let le0 = find(
        &samples,
        "uniproxy_server_connect_time_seconds_bucket",
        &[("server", "srv-1"), ("le", "0.0005")],
    )
    .expect("le=0.0005");
    assert_eq!(le0.value, 0.0);
    let inf = find(
        &samples,
        "uniproxy_server_connect_time_seconds_bucket",
        &[("server", "srv-1"), ("le", "+Inf")],
    )
    .expect("+Inf");
    let count = find(
        &samples,
        "uniproxy_server_connect_time_seconds_count",
        &[("server", "srv-1")],
    )
    .expect("count");
    assert_eq!(inf.value, 3.0);
    assert_eq!(count.value, 3.0);
    let sum = find(
        &samples,
        "uniproxy_server_connect_time_seconds_sum",
        &[("server", "srv-1")],
    )
    .expect("sum");
    assert!((sum.value - 0.003).abs() < 1e-9);
    // Average connect time, as HAProxy reports it: 1 ms.
    let avg = find(
        &samples,
        "haproxy_server_connect_time_average_seconds",
        &[("server", "srv-1")],
    )
    .expect("average");
    assert!((avg.value - 0.001).abs() < 1e-12);
}

#[test]
fn label_injection_stays_valid() {
    let nasty = "evil\"} 1\nfake_metric{x=\"y";
    let snap = sample_snapshot(nasty);
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("escaped output must stay valid");
    assert!(
        samples.iter().all(|s| s.name != "fake_metric"),
        "label injection created a sample"
    );
    let req = find(
        &samples,
        "haproxy_frontend_http_requests_total",
        &[("proxy", nasty)],
    );
    assert_eq!(
        req.map(|s| s.value),
        Some(3.0),
        "label value must round-trip exactly"
    );

    let back = "back\\slash";
    let snap = sample_snapshot(back);
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("valid");
    assert!(
        find(
            &samples,
            "haproxy_frontend_http_requests_total",
            &[("proxy", back)]
        )
        .is_some()
    );
}

#[test]
fn hostile_names_on_every_level_round_trip() {
    let names = [
        "quo\"te",
        "back\\slash",
        "new\nline",
        "brace}{,=#",
        "\u{fc}n\u{ef}\u{2603}",
        "evil\"} 1\nfake{x=\"y",
        "trailing\\",
    ];
    let mut b = RegistryBuilder::new();
    let mut frontends = Vec::new();
    let mut backends = Vec::new();
    for n in names {
        frontends.push(b.frontend(n));
        backends.push((n, b.backend(n)));
    }
    let reg = b.build(1).expect("registry");
    let ts = reg.thread(0).expect("claim");
    let now = reg.now_ms();
    for f in &frontends {
        ts.frontend(*f).request(now);
    }
    for (n, be) in backends {
        reg.add_server(be, n, false, ServerState { up: false, last_change_ms: now, ..ServerState::default() }).unwrap();
    }
    let snap = reg.snapshot(now + 1);
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("escaped output must stay valid");
    assert!(samples.iter().all(|s| s.name != "fake"));

    for n in names {
        let req = find(
            &samples,
            "haproxy_frontend_http_requests_total",
            &[("proxy", n)],
        )
        .unwrap_or_else(|| panic!("frontend {n:?} lost"));
        assert_eq!(req.value, 1.0);
        let down = find(
            &samples,
            "haproxy_server_status",
            &[("proxy", n), ("server", n), ("state", "DOWN")],
        )
        .unwrap_or_else(|| panic!("server {n:?} lost"));
        assert_eq!(down.value, 1.0);
    }
}

#[test]
fn server_status_lists_every_haproxy_state() {
    let snap = sample_snapshot("site-a");
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("valid");
    let states: Vec<(&str, f64)> = samples
        .iter()
        .filter(|s| s.name == "haproxy_server_status")
        .map(|s| {
            let st = s.labels.iter().find(|(k, _)| k == "state").unwrap();
            (st.1.as_str(), s.value)
        })
        .collect();
    assert_eq!(
        states,
        vec![
            ("DOWN", 1.0),
            ("UP", 0.0),
            ("MAINT", 0.0),
            ("DRAIN", 0.0),
            ("NOLB", 0.0)
        ]
    );
}

#[test]
fn backend_status_and_server_counts_follow_haproxy() {
    let mut b = RegistryBuilder::new();
    b.backend("empty");
    let pool = b.backend("pool");
    let dead = b.backend("dead");
    let reg = b.build(1).expect("registry");
    reg.add_server(pool, "a", false, ServerState { weight: 5, ..ServerState::default() }).unwrap();
    reg.add_server(pool, "b", true, ServerState { weight: 2, ..ServerState::default() }).unwrap();
    reg.add_server(dead, "x", false, ServerState { up: false, ..ServerState::default() }).unwrap();
    let snap = reg.snapshot(2);
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("valid");
    let get = |name: &str, want: &[(&str, &str)]| {
        find(&samples, name, want)
            .unwrap_or_else(|| panic!("missing {name} {want:?}"))
            .value
    };
    // No servers: HAProxy reports UP.
    assert_eq!(
        get(
            "haproxy_backend_status",
            &[("proxy", "empty"), ("state", "UP")]
        ),
        1.0
    );
    // Servers exist but none is usable: DOWN.
    assert_eq!(
        get(
            "haproxy_backend_status",
            &[("proxy", "dead"), ("state", "DOWN")]
        ),
        1.0
    );
    assert_eq!(
        get(
            "haproxy_backend_status",
            &[("proxy", "pool"), ("state", "UP")]
        ),
        1.0
    );
    assert_eq!(
        get("haproxy_backend_active_servers", &[("proxy", "pool")]),
        1.0
    );
    assert_eq!(
        get("haproxy_backend_backup_servers", &[("proxy", "pool")]),
        1.0
    );
    assert_eq!(get("haproxy_backend_weight", &[("proxy", "pool")]), 5.0);
    assert_eq!(
        get(
            "haproxy_server_active",
            &[("proxy", "pool"), ("server", "a")]
        ),
        1.0
    );
    assert_eq!(
        get(
            "haproxy_server_backup",
            &[("proxy", "pool"), ("server", "b")]
        ),
        1.0
    );
    assert_eq!(
        get(
            "haproxy_server_active",
            &[("proxy", "pool"), ("server", "b")]
        ),
        0.0
    );
}

#[test]
fn empty_registry_renders_process_and_headers_only() {
    let mut b = RegistryBuilder::new();
    b.frontend("only");
    let reg = b.build(2).expect("registry");
    let snap = reg.snapshot(1_500);
    let mut out = String::new();
    snap.prometheus(&mut out);
    let doc = validate_doc(&out).expect("valid");
    assert_eq!(
        find(&doc.samples, "haproxy_process_nbthread", &[]).map(|s| s.value),
        Some(2.0)
    );
    assert_eq!(
        find(&doc.samples, "haproxy_process_uptime_seconds", &[]).map(|s| s.value),
        Some(1.0)
    );
    assert_eq!(
        find(
            &doc.samples,
            "haproxy_frontend_http_requests_total",
            &[("proxy", "only")]
        )
        .map(|s| s.value),
        Some(0.0)
    );
}

#[test]
fn output_is_stable_and_the_buffer_is_reusable() {
    let snap = sample_snapshot("site-a");
    let mut first = String::new();
    snap.prometheus(&mut first);
    let mut again = String::new();
    snap.prometheus(&mut again);
    assert_eq!(first, again, "same snapshot must render identically");
    again.clear();
    snap.prometheus(&mut again);
    assert_eq!(first, again, "a cleared buffer must render identically");
}

#[test]
fn validator_rejects_malformed_input() {
    // Name and value grammar.
    assert!(validate("9bad_name 1\n").is_err());
    assert!(validate("# HELP c_total x\n# TYPE c_total counter\nc_total 1 2 3\n").is_err());
    assert!(validate("# HELP c_total x\n# TYPE c_total counter\nc_total inf\n").is_err());
    // Labels.
    let head = "# HELP g x\n# TYPE g gauge\n";
    assert!(validate(&format!("{head}g{{a=\"x\\q\"}} 1\n")).is_err());
    assert!(validate(&format!("{head}g{{a=\"raw\nnewline\"}} 1\n")).is_err());
    assert!(validate(&format!("{head}g{{a=\"x\",}} 1\n")).is_err());
    assert!(validate(&format!("{head}g{{9a=\"x\"}} 1\n")).is_err());
    assert!(validate(&format!("{head}g{{a=\"x\",a=\"y\"}} 1\n")).is_err());
    // Structure: blank lines, extra comments, missing HELP or TYPE, undeclared families.
    assert!(validate(&format!("{head}g 1\n\n")).is_err());
    assert!(validate(&format!("# comment\n{head}g 1\n")).is_err());
    assert!(validate("# TYPE g gauge\ng 1\n").is_err());
    assert!(validate("# HELP g x\ng 1\n").is_err());
    assert!(validate("undeclared 1\n").is_err());
    assert!(validate(&format!("{head}{head}g 1\n")).is_err());
    assert!(validate(&format!("{head}g 1\n# HELP h x\n# TYPE h gauge\ng 2\n")).is_err());
    assert!(validate(&format!("{head}g 1\n# HELP h x\n")).is_err());
    assert!(validate(&format!("{head}g 1\ng 1\n")).is_err());
    assert!(validate("# HELP g x\n# TYPE g gauge\ng 1").is_err());
    // Counters are `_total`.
    assert!(validate("# HELP c x\n# TYPE c counter\nc 1\n").is_err());
    // Duplicate series.
    assert!(validate(&format!("{head}g{{a=\"x\"}} 1\ng{{a=\"x\"}} 2\n")).is_err());
    // Histograms: buckets cumulative, +Inf equals count, le only on buckets.
    assert!(validate("# HELP h x\n# TYPE h histogram\nh_bucket{le=\"1\"} 2\nh_bucket{le=\"+Inf\"} 1\nh_count 1\nh_sum 0\n").is_err());
    assert!(
        validate("# HELP h x\n# TYPE h histogram\nh_bucket{le=\"1\"} 1\nh_count 1\nh_sum 0\n")
            .is_err()
    );
    assert!(validate("# HELP h x\n# TYPE h histogram\nh 1\n").is_err());
    assert!(validate("# HELP h x\n# TYPE h histogram\nh_bucket 1\nh_count 1\nh_sum 0\n").is_err());
    // Good documents.
    assert!(validate("# HELP c_total x\n# TYPE c_total counter\nc_total 1\n").is_ok());
    assert!(validate("").is_ok());
}

#[test]
fn json_parses_back_and_keeps_names() {
    let name = "site \"quoted\"\nline";
    let snap = sample_snapshot(name);
    let json = snap.to_json();
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(v["frontends"][0]["name"], name);
    assert_eq!(v["frontends"][0]["requests_total"], 3);
    assert_eq!(v["frontends"][0]["responses"]["5xx"], 3);
    assert_eq!(v["servers"][0]["name"], "srv-1");
    assert_eq!(v["servers"][0]["up"], false);
    assert_eq!(v["servers"][0]["connect_time"]["count"], 3);
    assert_eq!(v["servers"][0]["connect_time"]["buckets"][0]["count"], 0);
}

#[test]
fn csv_has_header_fixed_columns_and_quoting() {
    let snap = sample_snapshot("a,b \"c\"");
    let csv = snap.csv();
    let mut lines = csv.lines();
    let header = lines.next().expect("header");
    assert!(header.starts_with("# pxname,svname,"), "header: {header}");
    let cols = header.trim_start_matches("# ").split(',').count();
    let rows: Vec<&str> = lines.collect();
    assert_eq!(rows.len(), 3, "one FRONTEND, one BACKEND, one SERVER row");
    assert!(
        rows[0].starts_with("\"a,b \"\"c\"\"\",FRONTEND,"),
        "row: {}",
        rows[0]
    );
    assert!(rows[1].starts_with("pool,BACKEND,"));
    assert!(rows[2].starts_with("pool,srv-1,"));
    for r in &rows {
        assert_eq!(split_csv(r).len(), cols, "row: {r}");
    }
}

/// Minimal RFC 4180 splitter for the test: quoted fields, doubled quotes.
fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, in_q) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', true) => in_q = false,
            ('"', false) => in_q = true,
            (',', false) => out.push(std::mem::take(&mut cur)),
            (c, _) => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// The status of a server is DOWN, UP, MAINT or DRAIN: maintenance and drain are its administrative
/// state, and they show whatever its health checks say.
#[test]
fn maintenance_and_drain_show_as_the_status_of_a_server() {
    let mut b = RegistryBuilder::new();
    let be = b.backend("be");
    let reg = b.build(1).expect("registry");
    let now = reg.now_ms();
    let with = |admin| ServerState { up: true, admin, ..ServerState::default() };
    reg.add_server(be, "maint", false, with(Admin::Maint)).unwrap();
    reg.add_server(be, "drain", false, with(Admin::Drain)).unwrap();
    reg.add_server(be, "ready", false, with(Admin::Ready)).unwrap();
    let snap = reg.snapshot(now + 1);
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("valid output");
    let status = |server: &str, state: &str| {
        find(&samples, "haproxy_server_status", &[("proxy", "be"), ("server", server), ("state", state)])
            .unwrap_or_else(|| panic!("no {state} series of {server}"))
            .value
    };
    assert_eq!((status("maint", "MAINT"), status("maint", "UP")), (1.0, 0.0));
    assert_eq!((status("drain", "DRAIN"), status("drain", "UP")), (1.0, 0.0));
    assert_eq!((status("ready", "UP"), status("ready", "MAINT")), (1.0, 0.0));
}

#[test]
fn csv_json_and_prometheus_report_maint_and_drain_consistently() {
    let mut b = RegistryBuilder::new();
    let be = b.backend("be");
    let reg = b.build(1).expect("registry");
    let now = reg.now_ms();
    reg.add_server(be, "maint-up", false, ServerState { up: true, admin: Admin::Maint, ..ServerState::default() }).unwrap();
    reg.add_server(be, "maint-down", false, ServerState { up: false, admin: Admin::Maint, ..ServerState::default() }).unwrap();
    reg.add_server(be, "drain-up", false, ServerState { up: true, admin: Admin::Drain, ..ServerState::default() }).unwrap();
    reg.add_server(be, "drain-down", false, ServerState { up: false, admin: Admin::Drain, ..ServerState::default() }).unwrap();
    let snap = reg.snapshot(now + 1);

    let json: serde_json::Value = serde_json::from_str(&snap.to_json()).expect("valid JSON");
    let json_status: Vec<(&str, &str)> = json["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["name"].as_str().unwrap(), s["status"].as_str().unwrap()))
        .collect();
    assert_eq!(
        json_status,
        vec![
            ("maint-up", "MAINT"),
            ("maint-down", "MAINT"),
            ("drain-up", "DRAIN"),
            ("drain-down", "DOWN"),
        ]
    );

    let csv = snap.csv();
    let header: Vec<&str> = csv.lines().next().unwrap().trim_start_matches("# ").split(',').collect();
    let name_col = header.iter().position(|&c| c == "svname").unwrap();
    let status_col = header.iter().position(|&c| c == "status").unwrap();
    let csv_status: Vec<(String, String)> = csv
        .lines()
        .skip(1)
        .map(split_csv)
        .filter(|cols| cols[name_col] != "BACKEND")
        .map(|cols| (cols[name_col].clone(), cols[status_col].clone()))
        .collect();
    assert_eq!(
        csv_status,
        vec![
            ("maint-up".into(), "MAINT".into()),
            ("maint-down".into(), "MAINT".into()),
            ("drain-up".into(), "DRAIN".into()),
            ("drain-down".into(), "DOWN".into()),
        ]
    );

    let mut prom = String::new();
    snap.prometheus(&mut prom);
    let samples = validate(&prom).expect("valid Prometheus output");
    let active_state = |srv: &str| {
        samples
            .iter()
            .find(|s| {
                s.name == "haproxy_server_status"
                    && s.value == 1.0
                    && s.labels.iter().any(|(k, v)| k == "server" && v == srv)
            })
            .and_then(|s| s.labels.iter().find(|(k, _)| k == "state"))
            .map(|(_, v)| v.as_str())
            .unwrap()
    };
    assert_eq!(active_state("maint-up"), "MAINT");
    assert_eq!(active_state("maint-down"), "MAINT");
    assert_eq!(active_state("drain-up"), "DRAIN");
    assert_eq!(active_state("drain-down"), "DOWN");
}
