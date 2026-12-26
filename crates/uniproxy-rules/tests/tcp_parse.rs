//! Parsing of the four TCP rule phases: the TCP action matrix (configuration.txt 4.3, columns
//! "TCP RqCon RqSes RqCnt RsCnt"), phase restrictions, every TCP action's syntax, and the
//! `inspect-delay` pseudo-rule.

use crate::common;

use std::time::Duration;

use common::*;
use uniproxy_rules::matrix::{
    IMPLEMENTED, MATRIX, TCP_IMPLEMENTED, TCP_MATRIX, TCP_NOT_IMPLEMENTED,
};
use uniproxy_rules::{NOT_IMPLEMENTED, Phase};

const CON: Phase = Phase::TcpRequestConnection;
const SES: Phase = Phase::TcpRequestSession;
const CNT: Phase = Phase::TcpRequestContent;
const RSP: Phase = Phase::TcpResponseContent;

fn column(kw: &str) -> [bool; 4] {
    TCP_MATRIX
        .iter()
        .find(|(k, _)| *k == kw)
        .map(|(_, f)| *f)
        .unwrap_or_else(|| panic!("{kw} is not a TCP action"))
}

fn msg(phase: Phase, line: &str) -> String {
    parse_err(phase, line).message
}

// --- The matrix ------------------------------------------------------------------------------

#[test]
fn matrix_entries_agree_with_configuration_txt_4_3() {
    assert_eq!(column("accept"), [true, true, true, true]);
    assert_eq!(column("reject"), [true, true, true, true]);
    assert_eq!(column("silent-drop"), [true, true, true, true]);
    assert_eq!(column("close"), [false, false, false, true]);
    assert_eq!(column("capture"), [false, false, true, false]);
    assert_eq!(column("expect-proxy"), [true, false, false, false]);
    assert_eq!(column("expect-netscaler-cip"), [true, false, false, false]);
    assert_eq!(column("switch-mode"), [false, false, true, false]);
    assert_eq!(column("use-service"), [false, false, true, false]);
    assert_eq!(column("track-sc0"), [true, true, true, false]);
    assert_eq!(column("track-sc2"), [true, true, true, false]);
    assert_eq!(column("set-src"), [true, true, true, false]);
    assert_eq!(column("set-dst"), [true, true, true, false]);
    assert_eq!(column("sc-inc-gpc"), [true, true, true, true]);
    assert_eq!(column("sc-set-gpt0"), [true, true, true, true]);
    assert_eq!(column("set-var"), [true, true, true, true]);
    assert_eq!(column("set-log-level"), [false, false, true, true]);
}

/// The first column of the table in 4.3: `quic-initial` has four actions, and `do-log`.
#[test]
fn a_first_packet_is_accepted_refused_dropped_or_asked_for_its_address() {
    const QUIC: Phase = Phase::QuicInitial;
    for line in ["accept", "reject if { src 10.0.0.0/8 }", "dgram-drop unless { dst_port 443 }", "send-retry if { src_conn_rate(t) gt 10 }"] {
        parse_ok(QUIC, line);
    }
    for kw in ["silent-drop", "track-sc0 src", "set-src src", "set-var(sess.x) src", "deny", "expect-proxy layer4", "set-mark 1"] {
        assert!(msg(QUIC, kw).contains("not valid in quic-initial rules"), "{kw}: {}", msg(QUIC, kw));
    }
    assert!(msg(QUIC, "do-log").contains("not implemented yet"));
    assert!(msg(QUIC, "send-retry now").contains("now"), "{}", msg(QUIC, "send-retry now"));
    assert!(msg(QUIC, "accept if { src,set-var(sess.x) -m found }").contains("only proc. exists"));
    for kw in ["dgram-drop", "send-retry"] {
        assert!(msg(CON, kw).contains("not valid in tcp-request connection rules"));
    }
}

#[test]
fn http_only_actions_are_not_in_the_tcp_matrix() {
    for kw in [
        "set-header",
        "redirect",
        "return",
        "deny",
        "tarpit",
        "auth",
        "allow",
        "replace-path",
    ] {
        assert!(
            TCP_MATRIX.iter().all(|(k, _)| *k != kw),
            "{kw} must not be a TCP action"
        );
    }
}

#[test]
fn every_tcp_action_is_implemented_or_listed_exactly_once() {
    for (kw, _) in TCP_MATRIX {
        let implemented = TCP_IMPLEMENTED.contains(kw);
        let listed = TCP_NOT_IMPLEMENTED.iter().filter(|(a, _)| a == kw).count();
        assert!(
            implemented ^ (listed == 1),
            "{kw}: implemented={implemented}, listed={listed}"
        );
    }
    for (kw, reason) in TCP_NOT_IMPLEMENTED {
        assert!(
            TCP_MATRIX.iter().any(|(m, _)| m == kw),
            "{kw} is not a TCP action"
        );
        assert!(!reason.is_empty());
    }
    for kw in TCP_IMPLEMENTED {
        assert!(
            TCP_MATRIX.iter().any(|(m, _)| m == kw),
            "{kw} is not in the TCP matrix"
        );
    }
}

#[test]
fn http_lists_are_unchanged() {
    // The HTTP matrix and its lists keep their shape: the TCP additions are separate tables.
    for kw in ["normalize-uri", "set-timeout", "set-retries", "disable-l7-retry", "pause", "wait-for-body"] {
        assert!(IMPLEMENTED.contains(&kw), "{kw} is an HTTP action implemented here");
    }
    assert!(MATRIX.iter().any(|(k, _)| *k == "accept"));
    assert!(!IMPLEMENTED.contains(&"accept"));
    assert!(NOT_IMPLEMENTED.iter().all(|(k, _)| *k != "accept"));
}

// --- Phase restrictions ----------------------------------------------------------------------

#[test]
fn set_header_is_invalid_in_every_tcp_phase() {
    for phase in [CON, SES, CNT, RSP] {
        assert_eq!(
            msg(phase, "set-header X-A 1"),
            format!("'set-header' is not valid in {} rules", phase.keyword())
        );
    }
}

#[test]
fn http_only_actions_are_rejected_in_tcp_phases() {
    assert_eq!(
        msg(CNT, "redirect location /"),
        "'redirect' is not valid in tcp-request content rules"
    );
    assert_eq!(
        msg(CON, "deny"),
        "'deny' is not valid in tcp-request connection rules"
    );
    assert_eq!(
        msg(RSP, "allow"),
        "'allow' is not valid in tcp-response content rules"
    );
}

#[test]
fn tcp_actions_are_rejected_in_http_phases() {
    assert_eq!(
        parse_err(Phase::Request, "accept").message,
        "'accept' is not valid in http-request rules"
    );
}

#[test]
fn track_is_not_valid_in_tcp_response_content() {
    assert_eq!(
        msg(RSP, "track-sc0 src"),
        "'track-sc0' is not valid in tcp-response content rules"
    );
}

#[test]
fn accept_and_close_follow_their_columns() {
    parse_ok(CON, "accept");
    parse_ok(RSP, "accept");
    assert_eq!(
        msg(CNT, "close"),
        "'close' is not valid in tcp-request content rules"
    );
    parse_ok(RSP, "close");
}

// --- Connection-level actions ----------------------------------------------------------------

#[test]
fn accept_reject_and_silent_drop_parse_with_conditions() {
    parse_ok(CON, "accept if { src 192.0.2.0/24 }");
    parse_ok(CON, "reject if { src_port lt 1024 }");
    parse_ok(SES, "reject unless { src_port gt 1024 }");
    parse_ok(CNT, "reject no-warn");
    parse_ok(CNT, "silent-drop");
    parse_ok(CNT, "silent-drop rst-ttl 5");
    parse_ok(CNT, "silent-drop no-warn");
}

#[test]
fn silent_drop_rst_ttl_is_1_to_255() {
    assert!(msg(CNT, "silent-drop rst-ttl 0").contains("rst-ttl"));
    assert!(msg(CNT, "silent-drop rst-ttl 256").contains("rst-ttl"));
    assert!(msg(CNT, "silent-drop rst-ttl").contains("rst-ttl"));
}

#[test]
fn a_type_of_service_has_eight_bits() {
    for rule in ["set-fc-tos 0", "set-fc-tos 255", "set-tos 0xff", "set-fc-tos src,ipmask(8)"] {
        parse_ok(CNT, rule);
    }
    for rule in ["set-fc-tos 256", "set-fc-tos 0x", "set-fc-tos 0x+1", "set-fc-tos 08", "set-fc-tos 1a", "set-fc-tos 99999999999"] {
        assert!(msg(CNT, rule).contains("must be a number from 0 to 255"), "{rule}: {}", msg(CNT, rule));
    }
    assert!(msg(CNT, "set-fc-tos").contains("<number> or <expr>"));
    assert!(msg(CNT, "set-fc-tos 1 2").contains("unexpected argument"));
}

#[test]
fn expect_proxy_takes_layer4_only() {
    parse_ok(CON, "expect-proxy layer4");
    parse_ok(CON, "expect-proxy layer4 if { src 10.0.0.0/8 }");
    assert!(msg(CON, "expect-proxy layer5").contains("layer4"));
    assert!(msg(CON, "expect-proxy").contains("layer4"));
    assert_eq!(
        msg(CNT, "expect-proxy layer4"),
        "'expect-proxy' is not valid in tcp-request content rules"
    );
}

#[test]
fn track_sc_takes_a_key_and_an_optional_table() {
    parse_ok(CON, "track-sc0 src");
    parse_ok(SES, "track-sc1 src table per-ip");
    parse_ok(CNT, "track-sc2 req.hdr(x-forwarded-for,-1) table req-rate");
    assert!(msg(CON, "track-sc0").contains("<key>"));
    assert!(
        msg(CON, "track-sc0 src table").contains("<table>")
            || msg(CON, "track-sc0 src table").contains("table")
    );
}

#[test]
fn stick_counter_index_and_id_ranges() {
    parse_ok(CNT, "sc-inc-gpc(0,0)");
    parse_ok(CNT, "sc-inc-gpc(99,2)");
    assert!(
        msg(CNT, "sc-inc-gpc(100,0)").contains("0..99")
            || msg(CNT, "sc-inc-gpc(100,0)").contains("index")
    );
    parse_ok(CNT, "sc-inc-gpc(0,99)");
    assert!(msg(CNT, "sc-inc-gpc(0,100)").contains("0..99"));
    parse_ok(CNT, "track-sc12 src");
    for bad in ["track-sc100 src", "track-sc src", "track-sc07 src", "track-sc-1 src", "track-sc+1 src"] {
        assert!(msg(CNT, bad).contains("unknown action"), "{bad}");
    }
    parse_ok(CNT, "sc-inc-gpc0(1)");
    parse_ok(CNT, "sc-inc-gpc1(2)");
    assert!(
        msg(CNT, "sc-inc-gpc0(100)").contains("0..99")
    );
}

#[test]
fn sc_add_and_set_take_an_integer_or_an_expression() {
    parse_ok(CNT, "sc-add-gpc(0,0) 5");
    parse_ok(CNT, "sc-add-gpc(0,0) src_port");
    parse_ok(CON, "sc-set-gpt(3,1) 1");
    parse_ok(CON, "sc-set-gpt0(0) src_port");
    assert!(msg(CNT, "sc-add-gpc(0,0)").contains("needs"));
}

#[test]
fn set_src_and_set_dst_take_an_expression() {
    parse_ok(CON, "set-src src");
    parse_ok(SES, "set-dst dst");
    parse_ok(CNT, "set-src hdr(x-real-ip)");
    assert!(msg(CNT, "set-src").contains("needs"));
    assert_eq!(
        msg(RSP, "set-src src"),
        "'set-src' is not valid in tcp-response content rules"
    );
}

#[test]
fn capture_is_content_only_and_takes_a_length() {
    parse_ok(CNT, "capture req.ssl_sni len 64");
    assert_eq!(
        msg(RSP, "capture res.payload(0,4) len 4"),
        "'capture' is not valid in tcp-response content rules"
    );
    assert_eq!(
        msg(CON, "capture src len 4"),
        "'capture' is not valid in tcp-request connection rules"
    );
}

#[test]
fn set_var_unset_var_and_log_level_follow_their_columns() {
    parse_ok(CON, "set-var(sess.x) src");
    parse_ok(RSP, "unset-var(sess.x)");
    parse_ok(CNT, "set-var-fmt(sess.from) %[src]:%[src_port]");
    parse_ok(CNT, "set-log-level silent");
    assert_eq!(
        msg(CON, "set-log-level silent"),
        "'set-log-level' is not valid in tcp-request connection rules"
    );
}

// --- Not implemented -------------------------------------------------------------------------

#[test]
fn tcp_actions_outside_the_implemented_list_say_not_implemented() {
    assert_eq!(msg(CNT, "do-log bogus"), "do-log: expects 'profile <name>' or 'to <loggers>', not 'bogus'");
    assert_eq!(msg(CNT, "switch-mode http"), "not implemented yet: switch-mode");
    assert_eq!(msg(CON, "switch-mode http"), "'switch-mode' is not valid in tcp-request connection rules");
    assert_eq!(msg(CNT, "use-service prometheus-exporter"), "not implemented yet: use-service");
    assert_eq!(msg(CON, "expect-netscaler-cip layer4"), "not implemented yet: expect-netscaler-cip");
    assert_eq!(
        msg(CNT, "set-nice 10"),
        "not implemented yet: set-nice"
    );
}

// --- inspect-delay ---------------------------------------------------------------------------

fn delay_of(phase: Phase, lines: &[&str]) -> Option<Duration> {
    parse(phase, lines).expect("parses").inspect_delay()
}

#[test]
fn inspect_delay_is_a_pseudo_rule_of_the_content_phases() {
    assert_eq!(
        delay_of(CNT, &["inspect-delay 5s", "accept if { req.len gt 0 }"]),
        Some(Duration::from_secs(5))
    );
    assert_eq!(
        delay_of(RSP, &["inspect-delay 500"]),
        Some(Duration::from_millis(500))
    );
    assert_eq!(delay_of(CNT, &["accept"]), None);
}

#[test]
fn inspect_delay_units() {
    assert_eq!(
        delay_of(CNT, &["inspect-delay 250us"]),
        Some(Duration::from_micros(250))
    );
    assert_eq!(
        delay_of(CNT, &["inspect-delay 1500ms"]),
        Some(Duration::from_millis(1500))
    );
    assert_eq!(
        delay_of(CNT, &["inspect-delay 2m"]),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        delay_of(CNT, &["inspect-delay 1h"]),
        Some(Duration::from_secs(3600))
    );
    assert_eq!(
        delay_of(CNT, &["inspect-delay 1d"]),
        Some(Duration::from_secs(86400))
    );
    assert_eq!(delay_of(CNT, &["inspect-delay 0"]), Some(Duration::ZERO));
}

#[test]
fn inspect_delay_is_not_valid_in_connection_or_session_phases() {
    assert_eq!(
        msg(CON, "inspect-delay 5s"),
        "'inspect-delay' is not valid in tcp-request connection rules"
    );
    assert_eq!(
        msg(SES, "inspect-delay 5s"),
        "'inspect-delay' is not valid in tcp-request session rules"
    );
}

#[test]
fn inspect_delay_errors() {
    assert!(msg(CNT, "inspect-delay").contains("needs"));
    assert!(msg(CNT, "inspect-delay 5x").contains("time"));
    assert!(msg(CNT, "inspect-delay -1s").contains("time"));
    assert!(msg(CNT, "inspect-delay 5s if { src 10.0.0.0/8 }").contains("condition"));
    let errs = parse(CNT, &["inspect-delay 1s", "inspect-delay 2s"]).expect_err("twice");
    assert_eq!(errs.len(), 1);
    assert!(errs[0].message.contains("already"));
}

#[test]
fn a_content_rule_set_without_inspect_delay_reports_none() {
    assert_eq!(delay_of(CNT, &["reject if { req.len gt 1 }"]), None);
}
