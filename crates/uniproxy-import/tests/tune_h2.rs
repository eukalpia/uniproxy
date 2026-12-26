//! `tune.h2.*` and `tune.http.maxhdr` of the global section: what UniProxy takes from them, and
//! the values it refuses at their line.

use crate::common;
use common::*;
use uniproxy_config::model::Config;

/// A global section with `lines`, then a site that serves.
fn with_global(lines: &[&str]) -> String {
    let mut s = String::from("global\n");
    for l in lines {
        s.push_str("    ");
        s.push_str(l);
        s.push('\n');
    }
    s.push_str("defaults\n    mode http\nfrontend web\n    bind :8080\n    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n");
    s
}

fn limits(cfg: &Config) -> &uniproxy_config::model::Limits {
    &cfg.limits
}

#[test]
fn the_global_streams_and_window_apply_to_both_sides() {
    let (cfg, _) = ok(&with_global(&["tune.h2.max-concurrent-streams 250", "tune.h2.initial-window-size 128k"]));
    assert_eq!(limits(&cfg).http2.max_streams, 250);
    assert_eq!(limits(&cfg).http2.initial_window, 128 * 1024);
    assert_eq!(limits(&cfg).http2_upstream.max_streams, 250);
    assert_eq!(limits(&cfg).http2_upstream.initial_window, 128 * 1024);
}

/// HAProxy announces `tune.h2.max-frame-size` on every h2 connection, to clients and to servers.
#[test]
fn the_frame_size_applies_to_the_backend_side_too() {
    let (cfg, _) = ok(&with_global(&["tune.h2.max-frame-size 32k"]));
    assert_eq!(limits(&cfg).http2.max_frame_size, 32 * 1024);
    assert_eq!(limits(&cfg).http2_upstream.max_frame_size, 32 * 1024);
}

#[test]
fn a_frontend_setting_wins_over_the_global_one_whatever_the_order() {
    let (cfg, _) = ok(&with_global(&["tune.h2.fe.max-concurrent-streams 500", "tune.h2.max-concurrent-streams 250"]));
    assert_eq!(limits(&cfg).http2.max_streams, 500);
    assert_eq!(limits(&cfg).http2_upstream.max_streams, 250);
}

#[test]
fn the_frontend_limits_against_attacks_come_across() {
    let (cfg, _) = ok(&with_global(&[
        "tune.h2.fe.max-total-streams 5000",
        "tune.h2.fe.glitches-threshold 300",
        "tune.h2.fe.rxbuf 2m",
        "tune.h2.header-table-size 16k",
        "tune.h2.max-frame-size 32k",
    ]));
    let h = &limits(&cfg).http2;
    assert_eq!(h.max_total_streams, Some(5000));
    assert_eq!(h.glitches_threshold, 300);
    assert_eq!(h.connection_window, 2 * 1024 * 1024);
    assert_eq!(h.header_table_size, 16 * 1024);
    assert_eq!(h.max_frame_size, 32 * 1024);
}

#[test]
fn the_backend_side_comes_across() {
    let (cfg, _) = ok(&with_global(&["tune.h2.be.glitches-threshold 50", "tune.h2.be.rxbuf 4m"]));
    assert_eq!(limits(&cfg).http2_upstream.glitches_threshold, 50);
    assert_eq!(limits(&cfg).http2_upstream.connection_window, 4 * 1024 * 1024);
}

#[test]
fn the_kill_switch_takes_http2_off() {
    let (cfg, _) = ok(&with_global(&["tune.h2.fe.enabled off"]));
    assert!(!limits(&cfg).http2.enabled);
}

#[test]
fn websocket_over_http2_can_be_switched_off() {
    let (cfg, _) = ok(&with_global(&["h2-workaround-bogus-websocket-clients"]));
    assert!(!limits(&cfg).http2.websocket);
    let (cfg, _) = ok(&with_global(&["h2-workaround-bogus-websocket-clients", "no h2-workaround-bogus-websocket-clients", "maxconn 9"]));
    assert!(limits(&cfg).http2.websocket);
}

#[test]
fn maxhdr_is_the_header_field_count() {
    let (cfg, _) = ok(&with_global(&["tune.http.maxhdr 200"]));
    assert_eq!(limits(&cfg).max_header_fields, 200);
}

#[test]
fn a_window_out_of_bounds_becomes_the_nearest_one_with_a_warning() {
    let (cfg, d) = ok(&with_global(&["tune.h2.fe.rxbuf 8m", "tune.h2.initial-window-size 16384"]));
    assert_eq!(limits(&cfg).http2.connection_window, 4 * 1024 * 1024);
    assert_eq!(limits(&cfg).http2.initial_window, 65_535);
    assert!(has_warning(&d, 2, "rxbuf") && has_warning(&d, 3, "initial-window-size"), "{d:#?}");
}

/// Zero takes a limit away in HAProxy, or says that there is none, which is the default.
#[test]
fn a_limit_of_zero_leaves_the_usual_one() {
    let (cfg, d) = ok(&with_global(&[
        "tune.h2.fe.glitches-threshold 0",
        "tune.h2.max-concurrent-streams 0",
        "tune.h2.fe.max-total-streams 0",
    ]));
    assert_eq!(limits(&cfg).http2, uniproxy_config::model::Http2::default());
    assert!(has_warning(&d, 2, "glitches-threshold") && has_warning(&d, 3, "max-concurrent-streams"), "{d:#?}");
    assert_eq!(d.len(), 2, "{d:#?}");
}

#[test]
fn a_rapid_reset_setting_is_not_taken_over_but_says_so() {
    let (_, d) = ok(&with_global(&["tune.h2.fe.max-rst-at-once 1"]));
    assert!(has_warning(&d, 2, "max-rst-at-once"), "{d:#?}");
}

#[test]
fn the_queueing_and_buffer_settings_are_named_as_not_carried_over() {
    let (_, d) = ok(&with_global(&[
        "tune.h2.fe.max-frames-at-once 100",
        "tune.bufsize.large 1m",
        "tune.http.logurilen 2048",
    ]));
    assert!(has_warning(&d, 2, "max-frames-at-once"));
    assert!(has_warning(&d, 3, "tune.bufsize.large"));
    assert!(has_warning(&d, 4, "logurilen"));
}

#[test]
fn errors_and_glitches_of_clients_are_carried() {
    let of = |line: &str| {
        let limits = ok(&format!("global\n    {line}\nlisten web\n    mode http\n    bind :8080\n    server s1 10.0.0.1:80\n")).0.limits;
        (limits.http2.log_errors, limits.glitches_cpu)
    };
    use uniproxy_config::model::H2Errors;
    assert_eq!(of("tune.h2.log-errors connection"), (H2Errors::Connection, 0));
    assert_eq!(of("tune.glitches.kill.cpu-usage 80"), (H2Errors::Stream, 80));
    for bad in ["tune.h2.log-errors some", "tune.glitches.kill.cpu-usage 101"] {
        assert!(!fail(&format!("global\n    {bad}\n")).is_empty(), "{bad}");
    }
}
