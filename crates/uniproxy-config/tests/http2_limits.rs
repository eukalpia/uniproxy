//! `limits.http2`, `limits.http2_upstream` and `limits.max_header_fields`: defaults, and the bounds
//! that keep a value from opening an attack (rapid reset, memory per connection).

use uniproxy_config::from_yaml;

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

#[test]
fn defaults_are_the_ones_the_proxy_always_had() {
    let c = from_yaml(SITE, "t.yaml").unwrap();
    assert!(c.limits.http2.enabled);
    assert_eq!(c.limits.http2.max_streams, 100);
    assert_eq!(c.limits.http2.max_resets_per_second, 100);
    assert_eq!(c.limits.http2.max_total_streams, None);
    assert_eq!(c.limits.max_header_fields, 101);
}

#[test]
fn the_upstream_frame_size_is_read_and_has_its_bounds() {
    let src = format!("limits:\n  http2_upstream: {{max_frame_size: 32k}}\n{SITE}");
    assert_eq!(from_yaml(&src, "t.yaml").unwrap().limits.http2_upstream.max_frame_size, 32 * 1024);
    assert_eq!(from_yaml(SITE, "t.yaml").unwrap().limits.http2_upstream.max_frame_size, 16 * 1024);
    let small = format!("limits:\n  http2_upstream: {{max_frame_size: 8k}}\n{SITE}");
    assert!(from_yaml(&small, "t.yaml").is_err());
}

#[test]
fn values_are_read_with_their_units() {
    let src = format!(
        "limits:\n  max_header_fields: 200\n  http2: {{enabled: false, max_streams: 250, initial_window: 128k, max_frame_size: 32k, header_table_size: 16k, max_total_streams: 5000, connection_window: 2m}}\n  http2_upstream: {{max_streams: 50, initial_window: 64k, connection_window: 8m, glitches_threshold: 10}}\n{SITE}"
    );
    let c = from_yaml(&src, "t.yaml").unwrap();
    assert_eq!(c.limits.max_header_fields, 200);
    assert!(!c.limits.http2.enabled);
    assert_eq!(c.limits.http2.max_streams, 250);
    assert_eq!(c.limits.http2.initial_window, 128 * 1024);
    assert_eq!(c.limits.http2.max_frame_size, 32 * 1024);
    assert_eq!(c.limits.http2.header_table_size, 16 * 1024);
    assert_eq!(c.limits.http2.max_total_streams, Some(5000));
    assert_eq!(c.limits.http2.connection_window, 2 * 1024 * 1024);
    assert_eq!(c.limits.http2_upstream.max_streams, 50);
    assert_eq!(c.limits.http2_upstream.connection_window, 8 * 1024 * 1024);
    assert_eq!(c.limits.http2_upstream.glitches_threshold, 10);
}

#[test]
fn a_rapid_reset_budget_above_the_bound_is_refused_at_its_line() {
    let src = format!("limits:\n  http2:\n    max_resets_per_second: 1001\n{SITE}");
    let errs = from_yaml(&src, "t.yaml").unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].line, 3);
}

#[test]
fn bounds_on_windows_tables_and_streams_are_enforced() {
    for bad in [
        "limits:\n  http2: {initial_window: 2m}\n",
        "limits:\n  http2: {header_table_size: 128k}\n",
        "limits:\n  http2: {max_streams: 0}\n",
        "limits:\n  http2: {connection_window: 8m}\n",
        "limits:\n  http2_upstream: {connection_window: 32m}\n",
        "limits:\n  max_header_fields: 0\n",
        "limits:\n  max_header_fields: 40000\n",
    ] {
        let src = format!("{bad}{SITE}");
        assert!(from_yaml(&src, "t.yaml").is_err(), "accepted: {bad}");
    }
}

#[test]
fn an_unknown_http2_key_is_refused_with_a_hint() {
    let src = format!("limits:\n  http2: {{max_stream: 10}}\n{SITE}");
    let errs = from_yaml(&src, "t.yaml").unwrap_err();
    assert!(errs.iter().any(|e| e.message.contains("max_stream")), "{errs:?}");
}

#[test]
fn socket_buffers_are_read_per_side_and_bounded() {
    let src = format!("limits:\n  sockets:\n    client: {{rcvbuf: 64k, notsent_lowat: 16k}}\n    server: {{sndbuf: 1m}}\n{SITE}");
    let c = from_yaml(&src, "t.yaml").unwrap();
    assert_eq!(c.limits.sockets.client.rcvbuf, Some(64 * 1024));
    assert_eq!(c.limits.sockets.client.notsent_lowat, Some(16 * 1024));
    assert_eq!(c.limits.sockets.server.sndbuf, Some(1024 * 1024));
    let bad = format!("limits:\n  sockets:\n    client: {{rcvbuf: 1k}}\n{SITE}");
    assert!(from_yaml(&bad, "t.yaml").is_err());
}
