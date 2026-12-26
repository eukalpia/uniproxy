//! `set-headers-bin`, `add-headers-bin`, `del-headers-bin`: the block is a sample of the rule's
//! context, as `req.hdrs_bin` gives it.

use crate::common;

use std::borrow::Cow;

use common::*;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;
use uniproxy_rules::{Phase, Verdict};

/// The varint of HAProxy's SPOE encoding, for building blocks.
fn push_varint(out: &mut Vec<u8>, n: usize) {
    let mut i = n as u64;
    if i < 240 {
        out.push(i as u8);
        return;
    }
    out.push((i as u8) | 240);
    i = (i - 240) >> 4;
    while i >= 128 {
        out.push((i as u8) | 128);
        i = (i - 128) >> 7;
    }
    out.push(i as u8);
}

/// A block of the given fields, with its end marker.
fn block(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        push_varint(&mut out, name.len());
        out.extend_from_slice(name);
        push_varint(&mut out, value.len());
        out.extend_from_slice(value);
    }
    push_varint(&mut out, 0);
    push_varint(&mut out, 0);
    out
}

/// A context whose variable `txn.blk` holds `bytes`.
fn with_block(bytes: Vec<u8>) -> TestCtx {
    // Without the Host and User-Agent of `request()`, so that the lists are the test's own.
    let mut ctx = TestCtx::get("/a/b");
    ctx.vars.push(("txn.blk".to_owned(), Sample::Bin(Cow::Owned(bytes))));
    ctx
}

fn list(list: Option<&[(Vec<u8>, Vec<u8>)]>) -> Vec<(String, String)> {
    list.unwrap_or(&[])
        .iter()
        .map(|(n, v)| (String::from_utf8_lossy(n).into_owned(), String::from_utf8_lossy(v).into_owned()))
        .collect()
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
}

#[test]
fn set_headers_bin_replaces_each_named_field_and_appends_the_block_in_order() {
    let ctx = with_block(block(&[(b"X-A", b"1"), (b"X-B", b"2")])).header("X-A", "old").header("X-C", "kept");
    let rs = parse(Phase::Request, &["set-headers-bin var(txn.blk)"]).expect("parses");
    let (v, edits) = run(&rs, &ctx);
    assert_eq!(v, Verdict::Continue);
    assert_eq!(list(edits.request_headers()), pairs(&[("X-C", "kept"), ("X-A", "1"), ("X-B", "2")]));
    assert!(edits.wrote(b"x-a") && edits.wrote(b"X-B"));
}

#[test]
fn a_name_repeated_in_the_block_keeps_both_values_with_set() {
    let ctx = with_block(block(&[(b"X-A", b"1"), (b"X-A", b"2")])).header("X-A", "old");
    let rs = parse(Phase::Request, &["set-headers-bin var(txn.blk)"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(list(edits.request_headers()), pairs(&[("X-A", "1"), ("X-A", "2")]));
}

#[test]
fn add_headers_bin_keeps_the_fields_already_there() {
    let ctx = with_block(block(&[(b"X-A", b"1")])).header("X-A", "old");
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(list(edits.request_headers()), pairs(&[("X-A", "old"), ("X-A", "1")]));
}

#[test]
fn prefix_takes_only_the_names_that_start_with_it_and_case_counts() {
    let ctx = with_block(block(&[(b"X-P-1", b"a"), (b"Y-2", b"b"), (b"x-p-3", b"c")]));
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk) prefix X-P-"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(list(edits.request_headers()), pairs(&[("X-P-1", "a")]));
}

#[test]
fn a_field_that_frames_the_message_is_skipped() {
    let ctx = with_block(block(&[
        (b"Content-Length", b"0"),
        (b"Transfer-Encoding", b"chunked"),
        (b"connection", b"close"),
        (b"X-Ok", b"1"),
    ]));
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    let (v, edits) = run(&rs, &ctx);
    assert_eq!(v, Verdict::Continue);
    assert_eq!(list(edits.request_headers()), pairs(&[("X-Ok", "1")]));
}

#[test]
fn control_bytes_of_a_value_are_escaped_as_set_header_escapes_them() {
    let ctx = with_block(block(&[(b"X-Evil", b"a\r\nSet-Cookie: pwned=1\0end")]));
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let out = list(edits.request_headers());
    assert_eq!(out, pairs(&[("X-Evil", "a%0D%0ASet-Cookie: pwned=1%00end")]));
}

#[test]
fn a_long_value_uses_the_longer_varint_form() {
    let value = vec![b'v'; 300];
    let ctx = with_block(block(&[(b"X-Long", &value)]));
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let got = &edits.request_headers().expect("changed")[0].1;
    assert_eq!(got.len(), 300);
    assert!(got.iter().all(|&b| b == b'v'));
}

#[test]
fn a_block_without_its_end_marker_answers_500_and_writes_nothing() {
    let mut bytes = block(&[(b"X-A", b"1")]);
    bytes.truncate(bytes.len() - 2);
    let ctx = with_block(bytes).header("X-A", "old");
    let rs = parse(Phase::Request, &["set-headers-bin var(txn.blk)"]).expect("parses");
    let (v, edits) = run(&rs, &ctx);
    assert_eq!(respond_status(&v), 500);
    assert!(edits.request_headers().is_none());
}

#[test]
fn a_field_longer_than_the_length_it_announces_answers_500() {
    // The value announces 5 bytes and the block has 2 left.
    let ctx = with_block(vec![1, b'X', 1, b'A', 5, b'1', b'2']);
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    assert_eq!(respond_status(&run(&rs, &ctx).0), 500);
}

#[test]
fn a_name_that_is_not_a_token_answers_500() {
    let ctx = with_block(block(&[(b"X Bad", b"1")]));
    let rs = parse(Phase::Request, &["set-headers-bin var(txn.blk)"]).expect("parses");
    assert_eq!(respond_status(&run(&rs, &ctx).0), 500);
}

#[test]
fn an_end_marker_must_be_followed_by_an_empty_value() {
    let ctx = with_block(vec![0, 1, b'x']);
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    assert_eq!(respond_status(&run(&rs, &ctx).0), 500);
}

#[test]
fn more_fields_than_tune_http_maxhdr_answer_500() {
    let fields: Vec<(Vec<u8>, Vec<u8>)> = (0..102).map(|i| (format!("X-{i}").into_bytes(), b"v".to_vec())).collect();
    let refs: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    assert_eq!(respond_status(&run(&rs, &with_block(block(&refs))).0), 500);
}

#[test]
fn a_list_that_would_pass_the_field_limit_answers_500() {
    let mut ctx = with_block(block(&[(b"X-New", b"1")]));
    for i in 0..101 {
        ctx = ctx.header(&format!("X-{i}"), "v");
    }
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    assert_eq!(respond_status(&run(&rs, &ctx).0), 500);
}

#[test]
fn a_fields_block_that_is_too_large_answers_500() {
    let value = vec![b'v'; 16 * 1024];
    let rs = parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses");
    assert_eq!(respond_status(&run(&rs, &with_block(block(&[(b"X-Big", &value)]))).0), 500);
}

#[test]
fn a_sample_that_is_not_there_changes_nothing() {
    let rs = parse(Phase::Request, &["set-headers-bin var(txn.none)"]).expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
    assert!(edits.request_headers().is_none());
}

#[test]
fn in_a_response_rule_the_block_writes_the_response_fields() {
    let mut ctx = with_block(block(&[(b"X-R", b"1")]));
    ctx.res_headers.push((b"X-R".to_vec(), b"old".to_vec()));
    let rs = parse(Phase::Response, &["set-headers-bin var(txn.blk)"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(list(edits.response_headers()), pairs(&[("X-R", "1")]));
    assert!(edits.request_headers().is_none());
}

#[test]
fn del_headers_bin_removes_the_names_it_lists_exact_and_case_blind() {
    let ctx = with_block(block(&[(b"x-a", b""), (b"X-C", b"")]))
        .header("X-A", "1")
        .header("X-B", "2")
        .header("X-C", "3");
    let rs = parse(Phase::Request, &["del-headers-bin var(txn.blk)"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(list(edits.request_headers()), pairs(&[("X-B", "2")]));
}

#[test]
fn del_headers_bin_with_a_method_matches_by_prefix() {
    let ctx = with_block(block(&[(b"X-", b"")]))
        .header("X-A", "1")
        .header("Y-X", "2");
    let rs = parse(Phase::Request, &["del-headers-bin var(txn.blk) -m beg"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(list(edits.request_headers()), pairs(&[("Y-X", "2")]));
}

#[test]
fn del_headers_bin_never_removes_a_framing_field() {
    let ctx = with_block(block(&[(b"Content-Length", b"")])).header("Content-Length", "5").header("X-A", "1");
    let rs = parse(Phase::Request, &["del-headers-bin var(txn.blk)"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(list(edits.request_headers()), pairs(&[("Content-Length", "5"), ("X-A", "1")]));
}

/// A part of such a name may be a part of others as well.
#[test]
fn del_headers_bin_with_a_method_never_removes_a_framing_field_either() {
    let sent = [("Content-Length", "5"), ("Transfer-Encoding", "gzip"), ("Connection", "close"), ("Upgrade", "x"), ("Proxy-Authorization", "x")];
    let others = [("Content-Type", "text/plain"), ("Proxy-Id", "1"), ("X-Upgrade-To", "2"), ("X-Encoding", "3")];
    for (method, names, stays) in [
        ("beg", &[&b"Content-"[..], b"Transfer", b"Conn", b"Up", b"Proxy-"][..], &others[2..]),
        ("end", &[b"-Type", b"-Length", b"coding", b"tion", b"grade"], &others[1..3]),
        ("sub", &[b"n", b"ox"], &others[2..3]),
    ] {
        let block: Vec<(&[u8], &[u8])> = names.iter().map(|n| (*n, &b""[..])).collect();
        let mut ctx = with_block(self::block(&block));
        for (name, value) in sent.iter().chain(&others) {
            ctx = ctx.header(name, value);
        }
        let rs = parse(Phase::Request, &[&format!("del-headers-bin var(txn.blk) -m {method}")]).expect("parses");
        let (_, edits) = run(&rs, &ctx);
        assert_eq!(list(edits.request_headers()), pairs(&[&sent[..], stays].concat()), "{method}");
    }
}

#[test]
fn del_headers_bin_with_a_bad_block_answers_500() {
    let ctx = with_block(vec![3, b'a']).header("X-A", "1");
    let rs = parse(Phase::Request, &["del-headers-bin var(txn.blk)"]).expect("parses");
    assert_eq!(respond_status(&run(&rs, &ctx).0), 500);
}

#[test]
fn the_bin_header_actions_are_parsed_with_their_arguments() {
    parse_ok(Phase::Request, "set-headers-bin var(txn.blk)");
    parse_ok(Phase::Request, "add-headers-bin var(txn.blk) prefix X-");
    parse_ok(Phase::Request, "del-headers-bin var(txn.blk) -m sub");
    parse_ok(Phase::Response, "set-headers-bin var(txn.blk)");
    parse_ok(Phase::Response, "add-headers-bin var(txn.blk)");
    parse_ok(Phase::Response, "del-headers-bin var(txn.blk)");
}

#[test]
fn a_bin_header_action_with_a_bad_argument_is_an_error_at_its_place() {
    let e = parse_err(Phase::Request, "set-headers-bin var(txn.blk) suffix X-");
    assert_eq!(e.message, "unexpected argument 'suffix'");
    let e = parse_err(Phase::Request, "set-headers-bin");
    assert_eq!(e.message, "'set-headers-bin' needs a <expr> argument");
    let e = parse_err(Phase::Request, "set-headers-bin var(txn.blk) prefix");
    assert_eq!(e.message, "'set-headers-bin' needs a <str> argument");
    let e = parse_err(Phase::Request, "del-headers-bin var(txn.blk) -m reg");
    assert_eq!(e.message, "-m reg is unsupported with del-headers-bin due to performance reasons");
    let e = parse_err(Phase::Request, "del-headers-bin var(txn.blk) -m frob");
    assert_eq!(e.message, "-m with unsupported matching method 'frob'");
}

#[test]
fn the_bin_header_actions_are_not_valid_in_tcp_rules() {
    let e = parse_err(Phase::TcpRequestContent, "set-headers-bin var(txn.blk)");
    assert!(e.message.contains("not valid"), "{}", e.message);
}

/// A request has one Host, and it is the one that was written last.
#[test]
fn a_block_or_an_added_field_leaves_one_host() {
    let one = |rule: &str, bytes: Vec<u8>, phase: Phase| {
        let mut ctx = with_block(bytes).header("Host", "a.test").header("X-A", "old");
        ctx.res_headers.push((b"Host".to_vec(), b"a.test".to_vec()));
        let (v, edits) = run(&parse(phase, &[rule]).expect("parses"), &ctx);
        assert_eq!(v, Verdict::Continue);
        list(if phase == Phase::Request { edits.request_headers() } else { edits.response_headers() })
    };
    let two = || block(&[(b"host", b"b.test"), (b"X-A", b"1"), (b"Host", b"c.test"), (b"X-A", b"2")]);
    assert_eq!(
        one("add-headers-bin var(txn.blk)", two(), Phase::Request),
        pairs(&[("X-A", "old"), ("X-A", "1"), ("Host", "c.test"), ("X-A", "2")])
    );
    assert_eq!(one("set-headers-bin var(txn.blk)", two(), Phase::Request), pairs(&[("X-A", "1"), ("Host", "c.test"), ("X-A", "2")]));
    assert_eq!(one("add-header host b.test", Vec::new(), Phase::Request), pairs(&[("X-A", "old"), ("host", "b.test")]));
    // In a response it is a field like any other.
    assert_eq!(one("add-header Host b.test", Vec::new(), Phase::Response), pairs(&[("Host", "a.test"), ("Host", "b.test")]));
}

#[test]
fn a_host_that_is_none_leaves_the_one_there_is() {
    let ctx = with_block(block(&[(b"Host", b"b.test"), (b"Host", b"not a host")])).header("Host", "a.test");
    let (v, edits) = run(&parse(Phase::Request, &["add-headers-bin var(txn.blk)"]).expect("parses"), &ctx);
    assert_eq!((respond_status(&v), edits.request_headers().is_none()), (500, true));
    let (_, edits) = run(&parse(Phase::Request, &["add-header Host 'not a host'"]).expect("parses"), &ctx);
    assert!(edits.request_headers().is_none());
}
