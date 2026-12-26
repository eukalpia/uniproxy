//! Evaluation of the TCP rule phases: every action's effect, the verdicts, and the
//! inspect-delay cycle (`NeedMoreData` until the final call), following tcp_rules.c.

use crate::common;

use std::net::{IpAddr, SocketAddr};

use common::*;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;
use uniproxy_rules::edits::LogLevel;
use uniproxy_rules::{Edits, Phase, RuleSet, StickOp, TcpVerdict};

const CON: Phase = Phase::TcpRequestConnection;
const CNT: Phase = Phase::TcpRequestContent;
const RSP: Phase = Phase::TcpResponseContent;

/// configuration.txt 8.2.2-style connection: 192.0.2.1:40000 to 198.51.100.1:80.
fn conn() -> TestCtx {
    TestCtx::get("/")
}

fn with_request(payload: &[u8]) -> TestCtx {
    let mut c = conn();
    c.req_payload = Some(payload.to_vec());
    c
}

fn with_response(payload: &[u8]) -> TestCtx {
    let mut c = conn();
    c.res_payload = Some(payload.to_vec());
    c
}

fn eval(rs: &RuleSet, ctx: &TestCtx, edits: &mut Edits, final_call: bool) -> TcpVerdict {
    rs.eval_tcp(ctx, &mut Scratch::default(), edits, final_call)
}

fn once(rs: &RuleSet, ctx: &TestCtx) -> (TcpVerdict, Edits) {
    let mut edits = Edits::default();
    let v = eval(rs, ctx, &mut edits, true);
    (v, edits)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// --- Verdicts --------------------------------------------------------------------------------

#[test]
fn accept_is_final() {
    let rs = parse_ok_list(CON, &["accept", "reject"]);
    assert_eq!(once(&rs, &conn()).0, TcpVerdict::Accept);
}

#[test]
fn reject_is_final() {
    let rs = parse_ok_list(CON, &["reject", "accept"]);
    assert_eq!(once(&rs, &conn()).0, TcpVerdict::Reject);
}

#[test]
fn silent_drop_with_and_without_rst_ttl() {
    let rs = parse_ok_list(CNT, &["silent-drop"]);
    assert_eq!(
        once(&rs, &conn()).0,
        TcpVerdict::SilentDrop { rst_ttl: None }
    );
    let rs = parse_ok_list(CNT, &["silent-drop rst-ttl 5"]);
    assert_eq!(
        once(&rs, &conn()).0,
        TcpVerdict::SilentDrop { rst_ttl: Some(5) }
    );
}

#[test]
fn close_in_a_response_rule_is_final() {
    let rs = parse_ok_list(RSP, &["close", "accept"]);
    assert_eq!(once(&rs, &with_response(b"")).0, TcpVerdict::Close);
}

#[test]
fn no_matching_rule_continues_to_the_default() {
    let rs = parse_ok_list(CON, &["reject if { src 10.0.0.0/8 }"]);
    assert_eq!(once(&rs, &conn()).0, TcpVerdict::Continue);
    let empty = parse_ok_list(CON, &[]);
    assert_eq!(once(&empty, &conn()).0, TcpVerdict::Continue);
}

#[test]
fn conditions_select_the_action() {
    let rs = parse_ok_list(CON, &["reject if { src 192.0.2.0/24 }"]);
    assert_eq!(once(&rs, &conn()).0, TcpVerdict::Reject);
    let rs = parse_ok_list(CON, &["reject unless { src 192.0.2.0/24 }"]);
    assert_eq!(once(&rs, &conn()).0, TcpVerdict::Continue);
}

#[test]
fn eval_tcp_on_an_http_phase_does_nothing() {
    let rs = parse_ok_list(Phase::Request, &["set-var(txn.x) src"]);
    let mut edits = Edits::default();
    assert_eq!(eval(&rs, &conn(), &mut edits, true), TcpVerdict::Continue);
    assert!(edits.vars().next().is_none());
}

// --- Edits-only actions ----------------------------------------------------------------------

#[test]
fn track_records_the_key_and_table_and_continues() {
    let rs = parse_ok_list(CON, &["track-sc0 src table tbl", "accept"]);
    let (v, edits) = once(&rs, &conn());
    assert_eq!(v, TcpVerdict::Accept);
    let ops = edits.stick_ops();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        StickOp::Track {
            counter,
            table,
            key,
        } => {
            assert_eq!(*counter, 0);
            assert_eq!(table.as_deref(), Some("tbl"));
            assert_eq!(key, &Sample::Ip(ip("192.0.2.1")));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn a_counter_is_tracked_once_like_haproxy() {
    let rs = parse_ok_list(CON, &["track-sc0 src", "track-sc0 dst", "track-sc1 dst"]);
    let (_, edits) = once(&rs, &conn());
    let ops = edits.stick_ops();
    assert_eq!(ops.len(), 2, "{ops:?}");
    assert!(matches!(ops[0], StickOp::Track { counter: 0, .. }));
    assert!(matches!(ops[1], StickOp::Track { counter: 1, .. }));
}

#[test]
fn track_with_an_absent_key_records_nothing() {
    let rs = parse_ok_list(CNT, &["track-sc1 req.payload(0,4)"]);
    let (v, edits) = once(&rs, &conn());
    assert_eq!(v, TcpVerdict::Continue);
    assert!(edits.stick_ops().is_empty());
}

#[test]
fn gpc_and_gpt_actions_are_recorded_in_order() {
    let rs = parse_ok_list(
        CON,
        &[
            "sc-inc-gpc(3,1)",
            "sc-inc-gpc0(2)",
            "sc-inc-gpc1(0)",
            "sc-add-gpc(0,0) 7",
            "sc-set-gpt(5,2) 9",
            "sc-set-gpt0(1) 4",
        ],
    );
    let (_, edits) = once(&rs, &conn());
    assert_eq!(
        edits.stick_ops(),
        &[
            StickOp::IncGpc {
                counter: 1,
                index: 3
            },
            StickOp::IncGpcLegacy { counter: 2, gpc: 0 },
            StickOp::IncGpcLegacy { counter: 0, gpc: 1 },
            StickOp::AddGpc {
                counter: 0,
                index: 0,
                value: 7
            },
            StickOp::SetGpt {
                counter: 2,
                index: 5,
                value: 9
            },
            StickOp::SetGpt {
                counter: 1,
                index: 0,
                value: 4
            },
        ]
    );
}

#[test]
fn gpc_value_can_be_an_expression() {
    let rs = parse_ok_list(CON, &["sc-add-gpc(0,0) src_port"]);
    let (_, edits) = once(&rs, &conn());
    assert_eq!(
        edits.stick_ops(),
        &[StickOp::AddGpc {
            counter: 0,
            index: 0,
            value: 40000
        }]
    );
}

#[test]
fn set_src_and_set_dst_record_the_addresses() {
    let rs = parse_ok_list(CON, &["set-src dst", "set-dst str(2001:db8::7)", "set-dst-port int(65537)"]);
    let (ctx, (_, edits)) = (conn(), once(&rs, &conn()));
    let (src, dst) = (ctx.src.unwrap(), ctx.dst.unwrap());
    let changed = edits.client();
    assert_eq!(changed.src.over(Some(src)), Some(SocketAddr::new(ip("198.51.100.1"), src.port())), "the port stays");
    assert_eq!(changed.dst.over(Some(dst)), Some(SocketAddr::new(ip("2001:db8::7"), 1)));
}

#[test]
fn a_rule_sees_the_address_that_one_before_it_has_set() {
    let rs = parse_ok_list(CON, &["set-src str(203.0.113.9)", "set-src-port int(7)", "reject if { src 203.0.113.9 } { src_port 7 }"]);
    assert_eq!(once(&rs, &conn()).0, TcpVerdict::Reject);
}

#[test]
fn an_address_without_a_usable_value_stays() {
    let rs = parse_ok_list(CON, &["set-src str(nonsense)", "set-dst var(sess.none)"]);
    let (_, edits) = once(&rs, &conn());
    assert!(!edits.client().src.is_moved() && !edits.client().dst.is_moved());
}

#[test]
fn a_client_without_an_address_gets_one() {
    let moved = |rules: &[&str]| once(&parse_ok_list(CON, rules), &conn()).1.client().src.over(None);
    assert_eq!(moved(&["set-src str(192.0.2.9)"]), Some("192.0.2.9:0".parse().unwrap()));
    assert_eq!(moved(&["set-src str(\"::ffff:192.0.2.9\")"]), Some("192.0.2.9:0".parse().unwrap()), "one client has one address");
    assert_eq!(moved(&["set-src-port int(81)"]), Some("0.0.0.0:81".parse().unwrap()));
    assert_eq!(moved(&[]), None);
}

#[test]
fn the_type_of_service_is_a_number_or_an_expression() {
    for (rule, tos) in [("set-fc-tos 0x20", 0x20), ("set-tos 040", 0x20), ("set-fc-tos 32", 0x20), ("set-fc-tos int(16)", 16)] {
        let (_, edits) = once(&parse_ok_list(CON, &[rule]), &conn());
        assert_eq!(edits.client().packets.tos, Some(tos), "{rule}");
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn the_mark_has_32_bits() {
    for (rule, mark) in [("set-fc-mark 0xffffffff", u32::MAX), ("set-mark 7", 7), ("set-fc-mark int(-1)", u32::MAX)] {
        let (_, edits) = once(&parse_ok_list(CON, &[rule]), &conn());
        assert_eq!(edits.client().packets.mark, Some(mark), "{rule}");
    }
}

#[test]
fn expect_records_the_connection_setting() {
    let rs = parse_ok_list(CON, &["expect-proxy layer4 if { src 192.0.2.0/24 }"]);
    let (v, edits) = once(&rs, &conn());
    assert_eq!(v, TcpVerdict::Continue);
    assert!(edits.expects_proxy());
    let rs = parse_ok_list(CON, &["expect-proxy layer4 if { src 198.51.100.0/24 }"]);
    assert!(!once(&rs, &conn()).1.expects_proxy());
}

#[test]
fn capture_stores_the_cut_sample() {
    let rs = parse_ok_list(CNT, &["capture src len 5"]).bind_captures(&mut Vec::new());
    let (_, edits) = once(&rs, &conn());
    assert_eq!(edits.captures(), [(false, 0, b"192.0".to_vec())]);
}

#[test]
fn set_var_and_unset_var_work_in_tcp_phases() {
    let rs = parse_ok_list(CON, &["set-var(sess.x) src", "unset-var(sess.y)"]);
    let (v, edits) = once(&rs, &conn());
    assert_eq!(v, TcpVerdict::Continue);
    assert_eq!(edits.var("sess.x"), Some(&Sample::Ip(ip("192.0.2.1"))));
    assert!(edits.vars().any(|(n, v)| n == "sess.y" && v.is_none()));
}

#[test]
fn set_log_level_is_recorded() {
    let rs = parse_ok_list(CNT, &["set-log-level silent"]);
    let (_, edits) = once(&rs, &conn());
    assert_eq!(edits.log_level(), Some(LogLevel::Silent));
}

// --- The inspect-delay cycle -----------------------------------------------------------------

#[test]
fn a_condition_that_may_still_change_asks_for_more_data() {
    let rs = parse_ok_list(CNT, &["inspect-delay 5s", "accept if { req.len gt 3 }"]);
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(b"ab"), &mut edits, false),
        TcpVerdict::NeedMoreData
    );
}

#[test]
fn more_bytes_then_a_retry_decides_the_rule() {
    let rs = parse_ok_list(CNT, &["inspect-delay 5s", "accept if { req.len gt 3 }"]);
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(b"ab"), &mut edits, false),
        TcpVerdict::NeedMoreData
    );
    assert_eq!(
        eval(&rs, &with_request(b"abcd"), &mut edits, false),
        TcpVerdict::Accept
    );
}

#[test]
fn final_call_decides_with_the_data_it_has() {
    let rs = parse_ok_list(CNT, &["inspect-delay 5s", "accept if { req.len gt 3 }"]);
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(b"ab"), &mut edits, true),
        TcpVerdict::Continue
    );
}

#[test]
fn resuming_does_not_run_earlier_actions_again() {
    let rs = parse_ok_list(
        CNT,
        &[
            "inspect-delay 5s",
            "track-sc0 src",
            "accept if { req.len gt 3 }",
        ],
    );
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(b"ab"), &mut edits, false),
        TcpVerdict::NeedMoreData
    );
    assert_eq!(edits.stick_ops().len(), 1);
    assert_eq!(
        eval(&rs, &with_request(b"abcd"), &mut edits, false),
        TcpVerdict::Accept
    );
    assert_eq!(edits.stick_ops().len(), 1, "the track ran once");
}

#[test]
fn a_track_on_a_key_still_arriving_waits_for_it() {
    let rs = parse_ok_list(
        CNT,
        &["inspect-delay 5s", "track-sc0 req.payload(0,4)", "accept"],
    );
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(b"GE"), &mut edits, false),
        TcpVerdict::NeedMoreData
    );
    assert!(edits.stick_ops().is_empty());
    assert_eq!(
        eval(&rs, &with_request(b"GET "), &mut edits, false),
        TcpVerdict::Accept
    );
    assert!(matches!(
        edits.stick_ops(),
        [StickOp::Track { counter: 0, .. }]
    ));
}

#[test]
fn a_capture_on_a_key_still_arriving_waits_for_it() {
    let rs = parse_ok_list(
        CNT,
        &[
            "inspect-delay 5s",
            "capture req.payload(0,4) len 4",
            "accept",
        ],
    )
    .bind_captures(&mut Vec::new());
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(b"GE"), &mut edits, false),
        TcpVerdict::NeedMoreData
    );
    assert!(edits.captures().is_empty());
}

#[test]
fn without_an_inspect_delay_the_rules_are_final_at_once() {
    let rs = parse_ok_list(CNT, &["accept if { req.len gt 3 }"]);
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(b"ab"), &mut edits, false),
        TcpVerdict::Continue
    );
}

#[test]
fn connection_and_session_rules_never_wait() {
    let rs = parse_ok_list(CON, &["accept if { req.len gt 3 }"]);
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(b"ab"), &mut edits, false),
        TcpVerdict::Continue
    );
}

#[test]
fn response_rules_wait_for_the_response_bytes() {
    let rs = parse_ok_list(
        RSP,
        &[
            "inspect-delay 1s",
            "close if { res.payload(0,4) -m str HTTP }",
        ],
    );
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_response(b"HTT"), &mut edits, false),
        TcpVerdict::NeedMoreData
    );
    assert_eq!(
        eval(&rs, &with_response(b"HTTP/1.1"), &mut edits, false),
        TcpVerdict::Close
    );
}

#[test]
fn zero_length_response_matches_at_once_like_haproxy() {
    let rs = parse_ok_list(RSP, &["inspect-delay 1s", "reject if { res.len eq 0 }"]);
    let mut edits = Edits::default();
    // An equality test with zero matches at the beginning, as HAProxy's does.
    assert_eq!(
        eval(&rs, &with_response(b""), &mut edits, false),
        TcpVerdict::Reject
    );
}

/// The first ClientHello of `openssl s_client -tls1_2 -servername example.test` (see
/// `tls_client_hello.rs` for how it was captured).
const CH_TLS12: &str = "16030300d2010000ce03034f05e978eefb387bfd64850a0e5a52f165b9bfd91a78795c921c2b3e35e27a5800005ccca9cca8ccaac030c02cc028c024c014c00a009f006b0039ff8500c400880081009d003d003500c00084c02fc02bc027c023c013c009009e0067003300be0045009c003c002f00ba0041c011c00700050004c012c0080016000a00ff0100004900000011000f00000c6578616d706c652e74657374000b00020100000a000a0008001d00170018001900230000000d0018001608060601060308050501050308040401040302010203";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn sni_rule_end_to_end_on_a_real_hello() {
    let bytes = hex(CH_TLS12);
    let rs = parse_ok_list(
        CNT,
        &[
            "inspect-delay 5s",
            "reject unless { req.ssl_sni example.test }",
        ],
    );
    // Half a hello: the SNI is not known yet, so the rule waits.
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(&bytes[..60]), &mut edits, false),
        TcpVerdict::NeedMoreData
    );
    // The whole hello with the expected name: the rule does not reject.
    assert_eq!(
        eval(&rs, &with_request(&bytes), &mut edits, false),
        TcpVerdict::Continue
    );
    // The same rules on a hello for another name of the same length reject.
    let other = hex(&CH_TLS12.replace(&hex_of("example.test"), &hex_of("other.test.x")));
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(&other), &mut edits, false),
        TcpVerdict::Reject
    );
    // A final call on a cut hello: no SNI, so the rule rejects.
    let mut edits = Edits::default();
    assert_eq!(
        eval(&rs, &with_request(&bytes[..60]), &mut edits, true),
        TcpVerdict::Reject
    );
}

fn hex_of(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

// --- Helpers ---------------------------------------------------------------------------------

fn parse_ok_list(phase: Phase, lines: &[&str]) -> RuleSet {
    match parse(phase, lines) {
        Ok(rs) => rs,
        Err(errs) => panic!("{lines:?} should parse, got {errs:?}"),
    }
}
