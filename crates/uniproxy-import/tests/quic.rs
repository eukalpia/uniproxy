//! HTTP/3 in haproxy.cfg: `bind quic4@...`, its keywords, and `tune.quic.*`. They become
//! `listen.http3` and `limits.http3`.

use std::time::Duration;

use crate::common::*;
use uniproxy_config::model::{Address, Congestion, ListenOptions};
use uniproxy_import::Severity;

/// A site that serves, with `global` lines and frontend `binds`. Its first frontend line is 1 + the
/// count of global lines, so the tests know where a bind is.
fn doc(global: &[&str], binds: &[&str]) -> String {
    let mut s = String::from("global\n");
    for l in global {
        s.push_str("    ");
        s.push_str(l);
        s.push('\n');
    }
    s.push_str("defaults\n    mode http\nfrontend web\n");
    for b in binds {
        s.push_str("    ");
        s.push_str(b);
        s.push('\n');
    }
    s.push_str("    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n");
    s
}

/// The line of the first line of `src` that contains `needle`.
fn line_of(src: &str, needle: &str) -> usize {
    src.lines().position(|l| l.contains(needle)).expect(needle) + 1
}

const TLS: &str = "bind 0.0.0.0:443 ssl crt /x.pem";
const QUIC: &str = "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3";

/// What HAProxy does on QUIC without being asked (`harden.reject-privileged-ports.quic`).
const LOW_PORTS: &str = "dgram-drop if { src_port lt 1024 }";

fn initial(cfg: &uniproxy_config::model::Config) -> Vec<&str> {
    cfg.listen.quic_initial.iter().map(|r| r.text.as_str()).collect()
}

#[test]
fn the_rules_on_the_first_packet_go_to_the_listener() {
    let rules = ["stick-table type ip size 1k expire 1m store conn_rate(10s)", "acl bad src 192.0.2.0/24", "quic-initial dgram-drop if bad", "quic-initial send-retry if { src_conn_rate gt 10 }"];
    let (cfg, _) = ok(&doc(&[], &[&[TLS, QUIC], &rules[..]].concat()));
    assert_eq!(initial(&cfg), [LOW_PORTS, "dgram-drop if bad", "send-retry if { src_conn_rate(web) gt 10 }"]);
    assert_eq!((cfg.listen.acls[0].name.as_str(), cfg.listen.acls.len()), ("bad", 1));
    assert!(cfg.listen.tcp_request.is_empty());
}

#[test]
fn rules_on_the_first_packet_need_a_listener_for_quic() {
    for (global, binds) in [(&[][..], &[TLS][..]), (&["tune.quic.listen off"], &[TLS, QUIC])] {
        let src = doc(global, &[binds, &["quic-initial reject if { src 192.0.2.1 }"]].concat());
        let (cfg, d) = ok(&src);
        assert!(initial(&cfg).is_empty());
        assert!(d.iter().any(|d| d.severity == Severity::Warning && d.line == line_of(&src, "quic-initial") && d.message.contains("quic-initial")), "{d:#?}");
    }
    let src = doc(&[], &[TLS, QUIC, "quic-initial deny"]);
    assert!(has_error(&fail(&src), line_of(&src, "quic-initial"), "deny"));
}

#[test]
fn frontends_that_share_the_listener_for_quic_want_the_same_of_it() {
    let two = |second: &str| {
        let front = |name: &str, host: &str, rule: &str| {
            format!("frontend {name}\n    mode http\n    {TLS}\n    {QUIC}\n    {rule}\n    use_backend app if {{ hdr(host) {host} }}\n")
        };
        front("one", "a.test", "quic-initial send-retry") + &front("two", "b.test", second) + "backend app\n    mode http\n    server s1 10.0.0.1:8080\n"
    };
    assert_eq!(initial(&ok(&two("quic-initial send-retry")).0), [LOW_PORTS, "send-retry"]);
    assert_eq!(initial(&ok(&two("acl other path /x").replace("    quic-initial send-retry\n", "")).0), [LOW_PORTS], "without rules their ACLs may differ");
    let src = two("quic-initial reject if { src 192.0.2.1 }");
    assert!(has_error(&fail(&src), line_of(&src, "quic-initial reject"), "listen.quic_initial"));
}

#[test]
fn the_quic_pair_is_one_dual_stack_listener() {
    let src = doc(&[], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3", "bind quic6@[::]:443 ssl crt /x.pem alpn h3"]);
    let (cfg, _) = ok(&src);
    let h3 = cfg.listen.http3.expect("a listener");
    assert_eq!(h3.address, Address::Ip("[::]:443".parse().unwrap()));
    assert_eq!(h3.opts, ListenOptions { v4v6: true, ..ListenOptions::default() });
}

#[test]
fn a_quic_bind_on_the_address_of_https_says_on() {
    let src = doc(&[], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]);
    let (cfg, _) = ok(&src);
    let h3 = cfg.listen.http3.expect("a listener");
    assert_eq!(h3.address, Address::Ip("0.0.0.0:443".parse().unwrap()));
    let yaml = conv(&src).yaml.unwrap();
    assert!(yaml.contains("http3: on"), "{yaml}");
}

#[test]
fn another_port_is_written_as_an_address() {
    let src = doc(&[], &[TLS, "bind quic4@0.0.0.0:8443 ssl crt /x.pem alpn h3"]);
    let yaml = conv(&src).yaml.unwrap();
    assert!(yaml.contains("http3: \"0.0.0.0:8443\""), "{yaml}");
}

#[test]
fn quic_without_tls_on_the_frontend_says_what_to_add() {
    let src = doc(&[], &["bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]);
    let d = fail(&src);
    let line = line_of(&src, "quic4@");
    assert!(has_error(&d, line, "bind :443 ssl crt"), "{d:#?}");
}

#[test]
fn quic_in_mode_tcp_is_an_error() {
    let src = "defaults\n    mode tcp\nfrontend web\n    bind quic4@0.0.0.0:443 ssl crt /x.pem\n    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 4, "mode http"), "{d:#?}");
}

#[test]
fn quic_needs_a_certificate_and_speaks_h3_only() {
    let src = doc(&[], &[TLS, "bind quic4@0.0.0.0:443 alpn h3"]);
    assert!(has_error(&fail(&src), line_of(&src, "quic4@"), "crt"));
    let src = doc(&[], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h2"]);
    assert!(has_error(&fail(&src), line_of(&src, "quic4@"), "alpn \"h2\""));
}

#[test]
fn quic_with_a_different_address_each_is_an_error() {
    let src = doc(&[], &[TLS, "bind quic4@10.0.0.1:443 ssl crt /x.pem alpn h3", "bind quic4@10.0.0.2:443 ssl crt /x.pem alpn h3"]);
    let d = fail(&src);
    assert!(has_error(&d, line_of(&src, "10.0.0.2"), "несколько адресов HTTP/3"), "{d:#?}");
}

#[test]
fn other_certificates_are_named_in_a_warning() {
    let src = doc(&[], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /other.pem alpn h3"]);
    let (_, d) = ok(&src);
    assert!(has_warning(&d, line_of(&src, "quic4@"), "/other.pem"), "{d:#?}");
}

#[test]
fn the_keywords_of_the_bind_go_to_limits() {
    let src = doc(&[], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3 quic-cc-algo bbr(1m) quic-force-retry"]);
    let (cfg, _) = ok(&src);
    let h = &cfg.limits.http3;
    assert_eq!(h.congestion, Congestion::Bbr);
    assert_eq!(h.send_window, 1 << 20);
    assert_eq!(h.retry_from, 0);
}

#[test]
fn the_global_quic_settings_go_to_limits() {
    let global = [
        "tune.quic.fe.max-idle-timeout 45s",
        "tune.quic.fe.stream.max-concurrent 250",
        "tune.quic.fe.stream.rxbuf 2m",
        "tune.quic.fe.cc.max-win-size 300k",
        "tune.quic.fe.tx.udp-gso off",
        "tune.quic.fe.stream.max-total 5000",
        "tune.quic.fe.sec.glitches-threshold 300",
    ];
    let src = doc(&global, &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]);
    let (cfg, _) = ok(&src);
    let h = &cfg.limits.http3;
    assert_eq!((h.max_total_streams, h.glitches_threshold), (Some(5000), 300));
    assert_eq!(h.idle_timeout, Duration::from_secs(45));
    assert_eq!(h.max_streams, 250);
    assert_eq!(h.connection_window, 2 << 20);
    assert_eq!(h.send_window, 300 << 10);
    assert!(!h.segmentation);
}

/// As HAProxy 2.6 to 3.2 call them.
#[test]
fn the_older_names_mean_the_same() {
    let global = [
        "tune.quic.frontend.max-idle-timeout 45s",
        "tune.quic.frontend.max-streams-bidi 250",
        "tune.quic.frontend.max-data-size 2m",
        "tune.quic.frontend.default-max-window-size 300k",
        "tune.quic.disable-udp-gso",
        "tune.quic.retry-threshold 50",
        "tune.quic.socket-owner listener",
        "tune.quic.disable-tx-pacing",
    ];
    let src = doc(&global, &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]);
    let (cfg, d) = ok(&src);
    let h = &cfg.limits.http3;
    assert_eq!((h.idle_timeout, h.max_streams, h.retry_from_total), (Duration::from_secs(45), 250, Some(50)));
    assert_eq!((h.connection_window, h.send_window, h.segmentation), (2 << 20, 300 << 10, false));
    // What is not taken is named as the file names it.
    assert!(has_warning(&d, line_of(&src, "socket-owner"), "tune.quic.socket-owner"), "{d:#?}");
    assert!(has_warning(&d, line_of(&src, "disable-tx-pacing"), "tune.quic.disable-tx-pacing"), "{d:#?}");

    let (cfg, _) = ok(&doc(&["no-quic"], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]));
    assert_eq!(cfg.listen.http3, None);
}

#[test]
fn no_idle_timeout_becomes_the_longest() {
    let (cfg, d) = ok(&doc(&["tune.quic.fe.max-idle-timeout 0"], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]));
    assert_eq!(cfg.limits.http3.idle_timeout, Duration::from_secs(600));
    assert!(has_warning(&d, 2, "10m"), "{d:#?}");
}

#[test]
fn the_retry_threshold_and_the_memory_are_of_all_connections_together() {
    let bind = "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3";
    let (cfg, _) = ok(&doc(&["tune.quic.fe.sec.retry-threshold 50", "tune.quic.mem.tx-max 3g"], &[TLS, bind]));
    let h = &cfg.limits.http3;
    assert_eq!((h.retry_from, h.retry_from_total, h.send_memory), (100, Some(50), Some(3 << 30)));
    let (cfg, d) = ok(&doc(&["tune.quic.frontend.max-tx-mem 64k"], &[TLS, bind]));
    assert!(cfg.limits.http3.send_memory == Some(1 << 20) && has_warning(&d, 2, "взято 1048576"), "{d:#?}");
    assert_eq!(ok(&doc(&["tune.quic.mem.tx-max 0"], &[TLS, bind])).0.limits.http3.send_memory, None);
    assert!(has_error(&fail(&doc(&["tune.quic.mem.tx-max much"], &[TLS, bind])), 2, "much"));
}

#[test]
fn values_outside_our_bounds_become_the_nearest_with_a_warning() {
    let src = doc(&["tune.quic.fe.stream.max-concurrent 50000", "tune.quic.fe.max-idle-timeout 500ms"], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]);
    let (cfg, d) = ok(&src);
    assert_eq!(cfg.limits.http3.max_streams, 10_000);
    assert_eq!(cfg.limits.http3.idle_timeout, Duration::from_secs(1));
    assert!(has_warning(&d, 2, "взято 10000"), "{d:#?}");
    assert!(has_warning(&d, 3, "взято 1000"), "{d:#?}");
}

#[test]
fn zero_where_haproxy_refuses_it_is_an_error() {
    let src = doc(&["tune.quic.fe.stream.max-concurrent 0"], &[TLS]);
    assert!(has_error(&fail(&src), 2, "от 1"));
}

/// No limit of requests is our default. There is always one of glitches.
#[test]
fn a_limit_of_zero_leaves_the_usual_one() {
    let global = ["tune.quic.fe.stream.max-total 0", "tune.quic.frontend.glitches-threshold 0"];
    let (cfg, d) = ok(&doc(&global, &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]));
    let usual = uniproxy_config::model::Http3::default();
    assert_eq!((cfg.limits.http3.max_total_streams, cfg.limits.http3.glitches_threshold), (None, usual.glitches_threshold));
    assert!(!has_warning(&d, 2, "max-total") && has_warning(&d, 3, "glitches-threshold"), "{d:#?}");
}

#[test]
fn listen_off_means_no_listener() {
    let src = doc(&["tune.quic.listen off"], &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3"]);
    let (cfg, d) = ok(&src);
    assert_eq!(cfg.listen.http3, None);
    assert!(d.iter().any(|x| x.message.contains("HTTP/3 не слушается")), "{d:#?}");
}

#[test]
fn the_socket_and_the_algorithm_only_tuning_are_warnings() {
    let src = doc(
        &["tune.quic.fe.cc.hystart on", "tune.quic.be.stream.max-concurrent 5", "tune.quic.fe.sock-per-conn force-off"],
        &[TLS, "bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3 quic-socket listener"],
    );
    let (_, d) = ok(&src);
    assert!(has_warning(&d, 2, "hystart"), "{d:#?}");
    assert!(has_warning(&d, 3, "к серверам"), "{d:#?}");
    assert!(has_warning(&d, 4, "sock-per-conn"), "{d:#?}");
    assert!(has_warning(&d, line_of(&src, "quic-socket"), "quic-socket"), "{d:#?}");
}

#[test]
fn limited_quic_is_nothing() {
    let (_, d) = ok(&doc(&["limited-quic"], &["bind :8080"]));
    assert!(d.is_empty(), "{d:#?}");
}

#[test]
fn an_alt_svc_rule_of_the_file_stays_and_the_config_loads() {
    let src = "global\ndefaults\n    mode http\nfrontend web\n    bind 0.0.0.0:443 ssl crt /x.pem\n    bind quic4@0.0.0.0:443 ssl crt /x.pem alpn h3\n    http-after-response add-header alt-svc 'h3=\":443\"; ma=86400'\n    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(cfg.listen.http3.is_some());
}

/// HAProxy gives one stream a part of what all of them may receive ahead.
#[test]
fn the_part_of_a_stream_becomes_its_window() {
    let window = |lines: &[&str]| ok(&doc(lines, &["bind :443 ssl crt /etc/a.pem", "bind quic4@:443 ssl crt /etc/a.pem"])).0.limits.http3.stream_window;
    assert_eq!(window(&["tune.quic.fe.stream.data-ratio 50", "tune.quic.fe.stream.rxbuf 2m"]), 1 << 20);
    assert_eq!(window(&["tune.quic.fe.stream.data-ratio 90"]), (1 << 20) * 90 / 100);
    assert_eq!(window(&["tune.quic.fe.stream.data-ratio 1"]), 64 << 10);
    let (cfg, _) = ok(&doc(&["tune.quic.sec.stateless-reset-rate 200"], &["bind :443 ssl crt /etc/a.pem", "bind quic4@:443 ssl crt /etc/a.pem"]));
    assert_eq!(cfg.limits.http3.stateless_resets_per_second, Some(200));
    assert!(!fail(&doc(&["tune.quic.fe.stream.data-ratio 101"], &["bind :80"])).is_empty());
}
