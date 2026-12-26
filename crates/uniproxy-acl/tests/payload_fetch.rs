//! Layer 5/6 buffer fetches (configuration.txt 7.3.5) and the three-valued condition result
//! (`Tri`) that makes a rule wait for data (HAProxy `SMP_F_MAY_CHANGE`, acl.c).

use crate::fetch_common;
use crate::tls_common;

use fetch_common::*;
use tls_common::unhex;
use uniproxy_acl::cond::{AclSet, Tri};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fetch;
use uniproxy_acl::fetch::Volatility;
use uniproxy_acl::sample::{Arg, Sample};

fn req(payload: &[u8]) -> TestCtx {
    let mut c = TestCtx::get("/");
    c.req_payload = Some(payload.to_vec());
    c
}

fn bin(sample: Option<Sample<'_>>) -> Option<Vec<u8>> {
    match sample? {
        Sample::Bin(b) | Sample::Str(b) => Some(b.into_owned()),
        other => panic!("expected bytes, got {other:?}"),
    }
}

fn vol(name: &str, args: &[Arg]) -> Volatility {
    fetch::volatility(def(name), args)
}

// --- Volatility of each fetch ----------------------------------------------------------------

#[test]
fn stable_fetches_are_not_buffer_fetches() {
    assert_eq!(vol("src", &[]), Volatility::Stable);
    assert_eq!(vol("hdr", &[s("host")]), Volatility::Stable);
}

#[test]
fn sizes_always_may_change_while_data_arrives() {
    assert_eq!(vol("req.len", &[]), Volatility::Growing);
    assert_eq!(vol("req_len", &[]), Volatility::Growing);
    assert_eq!(vol("res.len", &[]), Volatility::Growing);
    // Length 0 means "to the end of the buffer", which grows too.
    assert_eq!(vol("req.payload", &[i(0), i(0)]), Volatility::Growing);
    assert_eq!(vol("res.payload", &[i(3), i(0)]), Volatility::Growing);
}

#[test]
fn fixed_windows_and_tls_fields_are_partial() {
    assert_eq!(vol("req.payload", &[i(0), i(4)]), Volatility::Partial);
    assert_eq!(vol("req.payload_lv", &[i(0), i(1)]), Volatility::Partial);
    assert_eq!(vol("req.ssl_sni", &[]), Volatility::Partial);
    assert_eq!(vol("req.ssl_ver", &[]), Volatility::Partial);
    assert_eq!(vol("req.ssl_hello_type", &[]), Volatility::Partial);
    assert_eq!(vol("req.rdp_cookie", &[]), Volatility::Partial);
}

// --- req.len / res.len -----------------------------------------------------------------------

#[test]
fn req_len_is_the_buffered_byte_count() {
    assert_eq!(int(run("req.len", &req(b"abc"), &[])), Some(3));
    assert_eq!(int(run("req_len", &req(b""), &[])), Some(0));
    assert_eq!(
        int(run("req.len", &TestCtx::get("/"), &[])),
        None,
        "no payload"
    );
}

#[test]
fn res_len_counts_the_response_buffer() {
    let mut c = TestCtx::get("/");
    c.res_payload = Some(b"HTTP/1.1".to_vec());
    assert_eq!(int(run("res.len", &c, &[])), Some(8));
}

// --- req.payload / res.payload ---------------------------------------------------------------

#[test]
fn payload_reads_a_window_at_an_offset() {
    let c = req(b"GET /index");
    assert_eq!(
        bin(run("req.payload", &c, &[i(0), i(4)])),
        Some(b"GET ".to_vec())
    );
    assert_eq!(
        bin(run("req.payload", &c, &[i(4), i(1)])),
        Some(b"/".to_vec())
    );
}

#[test]
fn payload_with_zero_length_reads_to_the_end() {
    let c = req(b"GET /index");
    assert_eq!(
        bin(run("req.payload", &c, &[i(4), i(0)])),
        Some(b"/index".to_vec())
    );
}

#[test]
fn payload_past_the_buffered_bytes_is_absent() {
    let c = req(b"GE");
    assert_eq!(bin(run("req.payload", &c, &[i(0), i(4)])), None);
    assert_eq!(bin(run("req.payload", &c, &[i(5), i(0)])), None);
}

#[test]
fn res_payload_reads_the_response_buffer() {
    let mut c = TestCtx::get("/");
    c.res_payload = Some(b"HTTP/1.1 200".to_vec());
    assert_eq!(
        bin(run("res.payload", &c, &[i(9), i(3)])),
        Some(b"200".to_vec())
    );
}

// --- payload_lv ------------------------------------------------------------------------------

#[test]
fn payload_lv_reads_a_length_prefixed_block() {
    // One length byte (2), then "xy" and "z".
    let c = req(&[0x02, b'x', b'y', b'z']);
    assert_eq!(
        bin(run("req.payload_lv", &c, &[i(0), i(1)])),
        Some(b"xy".to_vec())
    );
}

#[test]
fn payload_lv_second_offset_is_relative_to_the_end_of_the_length() {
    let c = req(&[0x02, b'x', b'y', b'z']);
    // Start after the length field plus one: "yz".
    assert_eq!(
        bin(run("req.payload_lv", &c, &[i(0), i(1), s("+1")])),
        Some(b"yz".to_vec())
    );
    // Absolute second offset: start at byte 0, which takes the length byte too.
    assert_eq!(
        bin(run("req.payload_lv", &c, &[i(0), i(1), i(0)])),
        Some(vec![0x02, b'x'])
    );
}

#[test]
fn payload_lv_with_missing_bytes_is_absent() {
    let c = req(&[0x05, b'a']);
    assert_eq!(bin(run("req.payload_lv", &c, &[i(0), i(1)])), None);
}

// --- SSL ClientHello fetches -----------------------------------------------------------------

const CH_TLS12: &str = "16030300d2010000ce03034f05e978eefb387bfd64850a0e5a52f165b9bfd91a78795c921c2b3e35e27a5800005ccca9cca8ccaac030c02cc028c024c014c00a009f006b0039ff8500c400880081009d003d003500c00084c02fc02bc027c023c013c009009e0067003300be0045009c003c002f00ba0041c011c00700050004c012c0080016000a00ff0100004900000011000f00000c6578616d706c652e74657374000b00020100000a000a0008001d00170018001900230000000d0018001608060601060308050501050308040401040302010203";

#[test]
fn ssl_fetches_read_the_first_client_hello() {
    let c = req(&unhex(CH_TLS12));
    assert_eq!(
        text(run("req.ssl_sni", &c, &[])),
        Some("example.test".into())
    );
    assert_eq!(int(run("req.ssl_ver", &c, &[])), Some(0x30003), "TLS 1.2 as HAProxy encodes it");
    assert_eq!(int(run("req.ssl_hello_type", &c, &[])), Some(1));
}

#[test]
fn deprecated_ssl_aliases_are_the_same_fetches() {
    let c = req(&unhex(CH_TLS12));
    assert_eq!(
        text(run("req_ssl_sni", &c, &[])),
        Some("example.test".into())
    );
    assert_eq!(int(run("req.ssl_ver", &c, &[])), Some(0x30003), "TLS 1.2 as HAProxy encodes it");
    assert_eq!(int(run("req_ssl_hello_type", &c, &[])), Some(1));
}

#[test]
fn ssl_fetches_are_absent_until_the_hello_is_complete() {
    let full = unhex(CH_TLS12);
    let c = req(&full[..full.len() - 1]);
    assert_eq!(text(run("req.ssl_sni", &c, &[])), None);
    assert_eq!(int(run("req.ssl_ver", &c, &[])), None);
}

#[test]
fn ssl_hello_type_needs_the_whole_handshake_message() {
    // Header and handshake type are here, the 0xce-byte body is not.
    let full = unhex(CH_TLS12);
    let c = req(&full[..9]);
    assert_eq!(int(run("req.ssl_hello_type", &c, &[])), None);
}

#[test]
fn ssl_ver_is_the_hello_version_as_major_times_256_plus_minor() {
    // HAProxy's encoding: (major << 16) + minor; the ACL dotted form 3.1 is the same value.
    let tls10 = req(&unhex(
        "1603010088010000840301de09cf37927712b823195f5068308df321a82f92230560ae6923778ab669aafb00002ec014c00a0039ff850088008100350084c013c00900330045002f0041c011c00700050004c012c0080016000a00ff0100002d00000011000f00000c6578616d706c652e74657374000b00020100000a000a0008001d00170018001900230000",
    ));
    assert_eq!(int(run("req.ssl_ver", &tls10, &[])), Some(0x30001));
}

// --- Three-valued conditions (Tri) -----------------------------------------------------------

fn tri(cond: &str, ctx: &TestCtx) -> Tri {
    let set = AclSet::new();
    let c = set
        .condition(cond)
        .unwrap_or_else(|e| panic!("{cond}: {e}"));
    c.eval_tri(ctx, &mut Scratch::default())
}

fn growing(payload: &[u8]) -> TestCtx {
    let mut c = req(payload);
    c.may_change = true;
    c
}

fn complete_data(payload: &[u8]) -> TestCtx {
    req(payload)
}

#[test]
fn absent_window_while_data_may_change_is_a_miss() {
    assert_eq!(
        tri("if { req.payload(0,3) -m str GET }", &growing(b"GE")),
        Tri::Miss
    );
}

#[test]
fn absent_window_with_complete_data_is_a_fail() {
    assert_eq!(
        tri("if { req.payload(0,3) -m str GET }", &complete_data(b"GE")),
        Tri::Fail
    );
}

#[test]
fn a_match_is_a_pass_even_while_data_may_change() {
    assert_eq!(
        tri("if { req.payload(0,3) -m str GET }", &growing(b"GET /")),
        Tri::Pass
    );
}

#[test]
fn a_mismatch_on_a_complete_window_is_a_fail_even_while_data_may_change() {
    assert_eq!(
        tri("if { req.payload(0,3) -m str GET }", &growing(b"PUT /")),
        Tri::Fail
    );
}

#[test]
fn size_equal_to_zero_matches_at_once_like_haproxy() {
    // HAProxy: a check with equality to zero almost always matches at the beginning.
    assert_eq!(tri("if { req.len eq 0 }", &growing(b"")), Tri::Pass);
}

#[test]
fn size_test_that_is_false_while_data_may_change_is_a_miss() {
    assert_eq!(tri("if { req.len gt 3 }", &growing(b"ab")), Tri::Miss);
    assert_eq!(tri("if { req.len gt 3 }", &complete_data(b"ab")), Tri::Fail);
}

#[test]
fn unless_does_not_turn_a_miss_into_a_pass() {
    assert_eq!(tri("unless { req.len gt 3 }", &growing(b"ab")), Tri::Miss);
    assert_eq!(
        tri("unless { req.len gt 3 }", &complete_data(b"ab")),
        Tri::Pass
    );
}

#[test]
fn negation_keeps_a_miss() {
    assert_eq!(
        tri("if !{ req.payload(0,3) -m str GET }", &growing(b"GE")),
        Tri::Miss
    );
    assert_eq!(
        tri("if !{ req.payload(0,3) -m str GET }", &complete_data(b"GE")),
        Tri::Pass
    );
}

#[test]
fn or_of_a_pass_and_a_miss_is_a_pass() {
    let c = growing(b"GET /");
    assert_eq!(
        tri(
            "if { req.len gt 100 } || { req.payload(0,3) -m str GET }",
            &c
        ),
        Tri::Pass
    );
}

#[test]
fn or_of_two_misses_is_a_miss_and_of_two_fails_a_fail() {
    let c = growing(b"GE");
    assert_eq!(
        tri(
            "if { req.len gt 100 } || { req.payload(0,3) -m str GET }",
            &c
        ),
        Tri::Miss
    );
    assert_eq!(
        tri(
            "if { src_port eq 1 } || { req.len gt 100 }",
            &complete_data(b"GE")
        ),
        Tri::Fail
    );
}

#[test]
fn and_with_a_fail_is_a_fail_even_with_a_miss() {
    let c = growing(b"GE");
    assert_eq!(
        tri("if { src_port eq 1 } { req.payload(0,3) -m str GET }", &c),
        Tri::Fail
    );
    assert_eq!(
        tri(
            "if { src_port eq 40000 } { req.payload(0,3) -m str GET }",
            &c
        ),
        Tri::Miss
    );
}

#[test]
fn stable_conditions_never_miss() {
    let mut c = TestCtx::get("/");
    c.may_change = true;
    assert_eq!(tri("if { src_port eq 40000 }", &c), Tri::Pass);
    assert_eq!(tri("if { src_port eq 1 }", &c), Tri::Fail);
}

#[test]
fn eval_tri_agrees_with_eval_when_nothing_may_change() {
    let set = AclSet::new();
    for payload in [&b"GET /"[..], b"PUT /", b"GE", b""] {
        let ctx = complete_data(payload);
        for cond in [
            "if { req.payload(0,3) -m str GET }",
            "if { req.len gt 2 }",
            "unless { req.len eq 0 }",
            "if !{ req.len lt 3 }",
        ] {
            let c = set.condition(cond).unwrap();
            let boolean = c.eval(&ctx, &mut Scratch::default());
            let t = c.eval_tri(&ctx, &mut Scratch::default());
            assert_eq!(
                t,
                if boolean { Tri::Pass } else { Tri::Fail },
                "{cond} on {payload:?}"
            );
        }
    }
}

// --- The lists of the ClientHello (req.ssl_cipherlist and the others) ------------------------

const CH_TLS13: &str = "16030300cb010000c70303b73c5506a2ea25e7ce4740d5374110bd8656159d2b6d2a55a49d6d07c45a7c6d2090aaf1c683ddceeb657e8145038e80df0d88950eecb23b0a839bd90860714a7e000813031302130100ff01000076002b0003020304003300260024001d00202faa83b4334be7550a2d23ccc42cf9102a54b6d0cac9f0dc59b62baf182bbe2d00000011000f00000c6578616d706c652e74657374000b00020100000a000a0008001d00170018001900230000000d00140012080606010603080505010503080404010403";

/// A hello with the given extensions, in one record.
fn hello_with(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let block = tls_common::extensions_block(extensions);
    let body = tls_common::client_hello_body(0x0303, &[], &[0x13, 0x01, 0xc0, 0x2f], Some(&block));
    tls_common::handshake_record(0x0301, 1, &body)
}

#[test]
fn cipherlist_is_the_bytes_of_the_offered_suites() {
    // The TLS 1.2 capture offers 0x5c bytes of suites, starting with TLS_ECDHE_ECDSA_CHACHA20.
    let c = req(&unhex(CH_TLS12));
    let list = bin(run("req.ssl_cipherlist", &c, &[])).expect("a cipher list");
    assert_eq!(list.len(), 0x5c);
    assert_eq!(&list[..2], &[0xcc, 0xa9]);
}

#[test]
fn supported_groups_and_sigalgs_are_the_extension_lists_without_their_length() {
    let c = req(&unhex(CH_TLS12));
    assert_eq!(bin(run("req.ssl_supported_groups", &c, &[])), Some(unhex("001d001700180019")));
    assert_eq!(bin(run("req.ssl_sigalgs", &c, &[])), Some(unhex("08060601060308050501050308040401040302010203")));
}

#[test]
fn keyshare_groups_are_the_group_of_each_share() {
    let c = req(&unhex(CH_TLS13));
    assert_eq!(bin(run("req.ssl_keyshare_groups", &c, &[])), Some(vec![0x00, 0x1d]));
    // The TLS 1.2 capture has no key_share extension.
    let c = req(&unhex(CH_TLS12));
    assert_eq!(bin(run("req.ssl_keyshare_groups", &c, &[])), None);
}

#[test]
fn a_list_that_runs_past_its_extension_is_absent_and_the_rest_of_the_hello_still_reads() {
    let sni = tls_common::sni_extension(b"example.test");
    // Groups declare 16 bytes of list, the extension holds 2; sigalgs declare a list of 2 bytes,
    // which is no list (a list has at least one entry of 2 bytes, so its length is 2 or more).
    let bad_groups = (10, vec![0x00, 0x10, 0x00, 0x1d]);
    let bad_sigalgs = (13, vec![0x00, 0x02]);
    let c = req(&hello_with(&[sni.clone(), bad_groups, bad_sigalgs]));
    assert_eq!(bin(run("req.ssl_supported_groups", &c, &[])), None);
    assert_eq!(bin(run("req.ssl_sigalgs", &c, &[])), None, "a list of one length byte is no list");
    assert_eq!(text(run("req.ssl_sni", &c, &[])), Some("example.test".into()), "the SNI is still read");
}

#[test]
fn a_key_share_entry_that_runs_past_the_list_gives_no_groups() {
    // One entry: group 0x001d, key length 0x0040 but only 4 key bytes follow.
    let share = vec![0x00, 0x08, 0x00, 0x1d, 0x00, 0x40, 0x01, 0x02];
    let c = req(&hello_with(&[(51, share)]));
    assert_eq!(bin(run("req.ssl_keyshare_groups", &c, &[])), None);
    // Two entries that fit: both groups, in order.
    let share = vec![0x00, 0x0c, 0x00, 0x17, 0x00, 0x02, 0xaa, 0xbb, 0x00, 0x18, 0x00, 0x02, 0xcc, 0xdd];
    let c = req(&hello_with(&[(51, share)]));
    assert_eq!(bin(run("req.ssl_keyshare_groups", &c, &[])), Some(vec![0x00, 0x17, 0x00, 0x18]));
}

#[test]
fn req_ssl_ver_is_the_same_fetch_as_req_ssl_ver_dotted() {
    let c = req(&unhex(CH_TLS12));
    assert_eq!(int(run("req_ssl_ver", &c, &[])), int(run("req.ssl_ver", &c, &[])));
    assert_eq!(int(run("req_ssl_ver", &c, &[])), Some(0x30003));
}

#[test]
fn the_list_fetches_need_the_whole_hello() {
    for name in ["req.ssl_cipherlist", "req.ssl_sigalgs", "req.ssl_supported_groups", "req.ssl_keyshare_groups"] {
        let cut = &unhex(CH_TLS13)[..60];
        assert_eq!(bin(run(name, &req(cut), &[])), None, "{name} on a cut hello");
    }
}

#[test]
fn res_payload_lv_and_the_old_names_read_their_buffer() {
    let mut c = req(&[0x02, b'x', b'y', b'z']);
    c.res_payload = Some(vec![0x01, b'r', b's']);
    assert_eq!(bin(run("res.payload_lv", &c, &[i(0), i(1)])), Some(b"r".to_vec()));
    assert_eq!(bin(run("payload", &c, &[i(1), i(2)])), Some(b"xy".to_vec()), "a request: req.payload");
    assert_eq!(bin(run("payload_lv", &c, &[i(0), i(1)])), Some(b"xy".to_vec()), "a request: req.payload_lv");
}

#[test]
fn payload_reads_the_response_where_a_response_is_judged() {
    let mut c = req(b"\x00\x02ab");
    c.res_payload = Some(b"\x00\x02cd".to_vec());
    assert_eq!(bin(run("payload", &c, &[i(2), i(2)])), Some(b"ab".to_vec()));
    assert_eq!(bin(run("payload_lv", &c, &[i(0), i(2)])), Some(b"ab".to_vec()));
    c.response = true;
    assert_eq!(bin(run("payload", &c, &[i(2), i(2)])), Some(b"cd".to_vec()));
    assert_eq!(bin(run("payload_lv", &c, &[i(0), i(2)])), Some(b"cd".to_vec()));
}
