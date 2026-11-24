//! Output formats: Prometheus text 0.0.4 (checked by a small validator written
//! here, which has its own negative tests), JSON (parsed back), CSV.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use uniproxy_stats::{RegistryBuilder, Snapshot};

/// A Prometheus sample line, parsed.
#[derive(Debug, Clone, PartialEq)]
struct Sample {
    name: String,
    labels: Vec<(String, String)>,
    value: f64,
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

/// Parses `{name="value",...}` starting at the `{`. Returns labels and the rest.
type Labels = Vec<(String, String)>;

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

/// Validates a whole exposition document; returns its samples.
fn validate(text: &str) -> Result<Vec<Sample>, String> {
    let mut types: HashMap<String, String> = HashMap::new();
    let mut samples = Vec::new();
    for (no, line) in text.split('\n').enumerate() {
        let err = |m: String| format!("line {}: {m}: {line:?}", no + 1);
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# ") {
            if let Some(help) = rest.strip_prefix("HELP ") {
                let name = help.split(' ').next().unwrap_or("");
                if !is_metric_name(name) {
                    return Err(err("bad HELP name".into()));
                }
                continue;
            }
            if let Some(ty) = rest.strip_prefix("TYPE ") {
                let mut it = ty.split(' ');
                let name = it.next().unwrap_or("");
                let kind = it.next().unwrap_or("");
                if !is_metric_name(name) {
                    return Err(err("bad TYPE name".into()));
                }
                if !["counter", "gauge", "histogram", "summary", "untyped"].contains(&kind) {
                    return Err(err(format!("bad TYPE kind {kind:?}")));
                }
                if types.insert(name.to_string(), kind.to_string()).is_some() {
                    return Err(err("duplicate TYPE".into()));
                }
                continue;
            }
            continue; // other comments are allowed
        }
        if line.starts_with('#') {
            return Err(err("comment without space".into()));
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
            return Err(err("trailing data after value".into()));
        }
        let value = parse_value(value_str).map_err(err)?;
        // The sample must belong to a family declared before it.
        let family = ["_bucket", "_sum", "_count"]
            .iter()
            .find_map(|suf| {
                name.strip_suffix(suf)
                    .filter(|b| types.get(*b).map(String::as_str) == Some("histogram"))
            })
            .unwrap_or(name);
        if !types.contains_key(family) {
            return Err(err(format!("sample of undeclared family {family:?}")));
        }
        samples.push(Sample {
            name: name.to_string(),
            labels,
            value,
        });
    }
    check_histograms(&samples, &types)?;
    Ok(samples)
}

/// Histogram invariants per label set (without `le`): buckets cumulative in `le`
/// order, last bucket `+Inf`, and `+Inf` equals `_count`.
fn check_histograms(samples: &[Sample], types: &HashMap<String, String>) -> Result<(), String> {
    for (family, kind) in types {
        if kind != "histogram" {
            continue;
        }
        let mut series: BTreeMap<String, Vec<(f64, f64)>> = BTreeMap::new();
        let mut counts: BTreeMap<String, f64> = BTreeMap::new();
        for s in samples {
            let key = |s: &Sample| {
                s.labels
                    .iter()
                    .filter(|(k, _)| k != "le")
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(",")
            };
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
    let s1 = b.server(be, "srv-1", false);
    let reg = b.build(2).expect("registry");
    let t0 = reg.thread(0).expect("claim");
    let t1 = reg.thread(1).expect("claim");
    for i in 0..3u64 {
        let f = t0.frontend(fe);
        f.connection_opened(i);
        f.request(i);
        f.bytes_in(100);
        f.response(200);
        f.response(503);
        let sv = t1.server(s1);
        sv.request(i);
        sv.response(200);
        sv.connect_time(Duration::from_micros(1_000));
        sv.response_time(Duration::from_micros(3_000));
        sv.total_time(Duration::from_micros(4_000));
    }
    reg.set_server_up(s1, false, 1_000);
    reg.snapshot(2_000)
}

#[test]
fn prometheus_output_is_valid_exposition() {
    let snap = sample_snapshot("site-a");
    let mut out = String::new();
    snap.prometheus(&mut out);
    let samples = validate(&out).expect("valid exposition");

    let req = find(
        &samples,
        "uniproxy_frontend_http_requests_total",
        &[("proxy", "site-a")],
    )
    .expect("fe requests");
    assert_eq!(req.value, 3.0);
    let r5 = find(
        &samples,
        "uniproxy_frontend_http_responses_total",
        &[("proxy", "site-a"), ("code", "5xx")],
    )
    .expect("5xx");
    assert_eq!(r5.value, 3.0);
    let down = find(
        &samples,
        "uniproxy_server_status",
        &[("server", "srv-1"), ("state", "DOWN")],
    )
    .expect("status");
    assert_eq!(down.value, 1.0);
    let up = find(
        &samples,
        "uniproxy_server_status",
        &[("server", "srv-1"), ("state", "UP")],
    )
    .expect("status");
    assert_eq!(up.value, 0.0);
    assert!(out.contains("# TYPE uniproxy_backend_connect_time_seconds histogram"));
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
        "uniproxy_frontend_http_requests_total",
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
            "uniproxy_frontend_http_requests_total",
            &[("proxy", back)]
        )
        .is_some()
    );
}

#[test]
fn validator_rejects_malformed_input() {
    assert!(validate("9bad_name 1\n").is_err());
    assert!(validate("ok_metric{a=\"x\\q\"} 1\n").is_err());
    assert!(validate("ok_metric{a=\"raw\nnewline\"} 1\n").is_err());
    assert!(validate("undeclared 1\n").is_err());
    assert!(validate("# TYPE h histogram\nh_bucket{le=\"1\"} 2\nh_bucket{le=\"+Inf\"} 1\nh_count 1\nh_sum 0\n").is_err());
    assert!(validate("# TYPE h histogram\nh_bucket{le=\"1\"} 1\nh_count 1\nh_sum 0\n").is_err());
    assert!(validate("# TYPE c counter\nc 1 2 3\n").is_err());
    assert!(validate("# TYPE c counter\nc 1\n").is_ok());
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
