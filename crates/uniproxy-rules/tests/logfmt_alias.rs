//! The aliases of configuration.txt 8.2.6 that have no test of their own in `logfmt.rs`: each
//! one prints the value of its [`LogInfo`] method in the form log.c gives it, and an unknown
//! value prints `-` (or `-1` for a timer).

use crate::common;

use common::log::Info;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{TestCtx, Timers};
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::LogTime;

/// Renders an access-log line of `text` with the values of `info`.
fn log(text: &str, info: &Info) -> String {
    let fmt =
        LogFmt::compile(text, &AclSet::new(), false).unwrap_or_else(|e| panic!("{text}: {e}"));
    let mut out = Vec::new();
    fmt.render_log(&TestCtx::get("/"), info, &mut Scratch::default(), &mut out);
    String::from_utf8(out).expect("utf8")
}

#[test]
fn o_sets_the_flags_of_the_items_after_it() {
    // `%{+Q}o` quotes every text item that follows it (log.c, LOG_OPT_QUOTE).
    let info = Info::http_example();
    // `%o` itself writes nothing; the space after it is text.
    assert_eq!(log("%{+Q}o %s", &info), " \"srv1\"");
    assert_eq!(log("%s %{+Q}o %s", &info), "srv1  \"srv1\"");
}

#[test]
fn unique_id_is_the_id_of_the_request_or_nothing() {
    let info = Info {
        unique_id: Some(b"0123-abc".to_vec()),
        ..Info::empty()
    };
    assert_eq!(log("%ID", &info), "0123-abc");
    assert_eq!(log("%ID", &Info::empty()), "-");
}

#[test]
fn captured_request_headers_default_and_clf_styles() {
    let info = Info {
        req_caps: vec![Some(b"a".to_vec()), None],
        ..Info::empty()
    };
    // Braces: `|` between captures, nothing for an absent one.
    assert_eq!(log("%hr", &info), "{a|}");
    // CLF list: a space between captures, `-` for an absent one.
    assert_eq!(log("%hrl", &info), "a -");
    // No capture configured: nothing at all, in either style.
    assert_eq!(log("%hr|%hrl", &Info::empty()), "|");
}

#[test]
fn captured_response_headers_default_and_clf_styles() {
    let info = Info {
        resp_caps: vec![None, Some(b"text/plain".to_vec())],
        ..Info::empty()
    };
    assert_eq!(log("%hs", &info), "{|text/plain}");
    assert_eq!(log("%hsl", &info), "- text/plain");
    assert_eq!(log("%hs|%hsl", &Info::empty()), "|");
}

#[test]
fn ssl_cipher_and_version_of_the_client_connection() {
    assert_eq!(
        log("%sslc %sslv", &Info::https_example()),
        "TLS_AES_256_GCM_SHA384 TLSv1.3"
    );
    assert_eq!(log("%sslc|%sslv", &Info::http_example()), "-|-");
}

#[test]
fn log_origin_and_hostname() {
    let info = Info {
        log_origin: Some("txn_close"),
        hostname: Some(b"gw1".to_vec()),
        ..Info::empty()
    };
    assert_eq!(log("%OG %H", &info), "txn_close gw1");
    assert_eq!(log("%OG %H", &Info::empty()), "- -");
}

#[test]
fn data_and_queue_timers_print_minus_one_when_unknown() {
    let info = Info {
        timers: Timers { handshake: Some(0), idle: Some(0), header: Some(0), data: Some(60), ..Timers::default() },
        ..Info::empty()
    };
    assert_eq!(log("%Td %Tq", &info), "60 0");
    assert_eq!(log("%Td %Tq", &Info::empty()), "-1 -1");
}

#[test]
fn cookies_are_captured_strings_or_nothing() {
    let info = Info {
        request_cookie: Some(b"sess".to_vec()),
        ..Info::empty()
    };
    assert_eq!(log("%CC %CS", &info), "sess -");
}

#[test]
fn counters_of_backend_server_and_queues() {
    let info = Info {
        beconn: Some(4),
        srv_conn: Some(2),
        backend_queue: Some(1),
        srv_queue: Some(3),
        request_counter: Some(42),
        log_counter: Some(7),
        ..Info::empty()
    };
    assert_eq!(log("%bc %sc %bq %sq", &info), "4 2 1 3");
    assert_eq!(log("%rt %lc", &info), "42 7");
    assert_eq!(log("%bc %sc %bq %sq %rt %lc", &Info::empty()), "- - - - - -");
}

#[test]
fn backend_source_and_server_addresses_split_ip_and_port() {
    let info = Info {
        backend_addr: Some("10.0.0.5:4444".parse().unwrap()),
        server_addr: Some("10.0.0.9:8080".parse().unwrap()),
        ..Info::empty()
    };
    assert_eq!(log("%bi:%bp", &info), "10.0.0.5:4444");
    assert_eq!(log("%si:%sp", &info), "10.0.0.9:8080");
    assert_eq!(log("%bi:%bp", &Info::empty()), "-:-");
}

#[test]
fn milliseconds_of_the_accept_date_have_three_digits() {
    let info = Info {
        accept_date: Some(LogTime { secs: 1, millis: 7 }),
        ..Info::empty()
    };
    assert_eq!(log("%ms", &info), "007");
}
