//! Layer 4 / TLS / internal-state / constant / time / variable fetches (7.3.2–7.3.4).

use crate::fetch_common;

use std::net::IpAddr;

use fetch_common::{boolean, int, run, s, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::{Arg, Sample};

fn ip(sample: Option<Sample<'_>>) -> Option<IpAddr> {
    match sample? {
        Sample::Ip(a) => Some(a),
        other => panic!("expected ip, got {other:?}"),
    }
}

#[test]
fn src_and_dst_addresses_and_ports() {
    let c = TestCtx::get("/");
    assert_eq!(
        ip(run("src", &c, &[])).map(|a| a.to_string()).as_deref(),
        Some("192.0.2.1")
    );
    assert_eq!(int(run("src_port", &c, &[])), Some(40000));
    assert_eq!(
        ip(run("dst", &c, &[])).map(|a| a.to_string()).as_deref(),
        Some("198.51.100.1")
    );
    assert_eq!(int(run("dst_port", &c, &[])), Some(80));
}

#[test]
fn ipv6_addresses_are_reported_as_is() {
    let c = TestCtx {
        src: Some("[2001:db8::7]:5000".parse().unwrap()),
        ..TestCtx::default()
    };
    assert_eq!(
        ip(run("src", &c, &[])).map(|a| a.to_string()).as_deref(),
        Some("2001:db8::7")
    );
    assert_eq!(int(run("src_port", &c, &[])), Some(5000));
}

#[test]
fn layer4_fetches_fail_without_connection_info() {
    let c = TestCtx::default();
    for name in [
        "src",
        "src_port",
        "dst",
        "dst_port",
        "src_is_local",
        "dst_is_local",
    ] {
        assert!(run(name, &c, &[]).is_none(), "{name}");
    }
}

#[test]
fn src_is_local_is_an_address_of_this_machine() {
    // Loopback, and 192.0.2.0/24, which is for documentation and on no machine.
    let mut c = TestCtx::get("/");
    c.src = Some("127.0.0.1:1".parse().unwrap());
    assert_eq!(boolean(run("src_is_local", &c, &[])), Some(true));
    c.src = Some("[::1]:1".parse().unwrap());
    assert_eq!(boolean(run("src_is_local", &c, &[])), Some(true));
    c.src = Some("[::ffff:127.0.0.1]:1".parse().unwrap());
    assert_eq!(boolean(run("src_is_local", &c, &[])), Some(true));
    for of_another in ["192.0.2.1:1", "0.0.0.0:1", "[::]:1", "[::ffff:0.0.0.0]:1", "224.0.0.1:1", "[ff02::1]:1", "255.255.255.255:1"] {
        c.src = Some(of_another.parse().unwrap());
        c.dst = c.src;
        for _ in 0..2 {
            assert_eq!(boolean(run("src_is_local", &c, &[])), Some(false), "{of_another}");
            assert_eq!(boolean(run("dst_is_local", &c, &[])), Some(false), "{of_another}");
        }
    }
}

#[test]
fn an_address_of_an_interface_is_local() {
    // The address this machine would speak from to the outside; nothing is sent. A machine
    // without a route has none to check.
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    if probe.connect("192.0.2.1:9").is_ok() {
        let own = probe.local_addr().unwrap();
        assert!(!own.ip().is_loopback());
        let c = TestCtx { src: Some(own), dst: Some(own), ..TestCtx::get("/") };
        assert_eq!(boolean(run("src_is_local", &c, &[])), Some(true), "{own}");
        assert_eq!(boolean(run("dst_is_local", &c, &[])), Some(true), "{own}");
    }
}

#[test]
fn dst_is_local_uses_the_same_rule_on_destination() {
    let mut c = TestCtx::get("/");
    c.dst = Some("127.0.0.1:80".parse().unwrap());
    assert_eq!(boolean(run("dst_is_local", &c, &[])), Some(true));
    c.dst = Some("198.51.100.1:80".parse().unwrap());
    assert_eq!(boolean(run("dst_is_local", &c, &[])), Some(false));
}

fn counters() -> TestCtx {
    TestCtx {
        counters: vec![
            ("fe_conn".into(), None, 7),
            ("be_conn".into(), Some("be1".into()), 3),
            ("nbsrv".into(), Some("be1".into()), 2),
            ("srv_conn".into(), Some("be1/s1".into()), 1),
            ("avg_queue".into(), Some("be1".into()), 0),
            ("connslots".into(), Some("be1".into()), 40),
            ("be_sess_rate".into(), Some("be1".into()), 12),
            ("fe_sess_rate".into(), None, 5),
            ("fe_req_rate".into(), None, 9),
        ],
        ..TestCtx::get("/")
    }
}

#[test]
fn frontend_counters_default_to_current_frontend() {
    let c = counters();
    assert_eq!(int(run("fe_conn", &c, &[])), Some(7));
    assert_eq!(int(run("fe_sess_rate", &c, &[])), Some(5));
    assert_eq!(int(run("fe_req_rate", &c, &[])), Some(9));
    assert!(run("fe_conn", &c, &[s("other")]).is_none());
}

#[test]
fn backend_counters_take_optional_backend_name() {
    let c = counters();
    assert_eq!(int(run("be_conn", &c, &[s("be1")])), Some(3));
    assert_eq!(
        int(run("be_conn", &c, &[])),
        None,
        "no current backend in this context"
    );
    assert_eq!(int(run("nbsrv", &c, &[s("be1")])), Some(2));
    assert_eq!(int(run("avg_queue", &c, &[s("be1")])), Some(0));
    assert_eq!(int(run("connslots", &c, &[s("be1")])), Some(40));
    assert_eq!(int(run("be_sess_rate", &c, &[s("be1")])), Some(12));
}

#[test]
fn server_counter_takes_backend_slash_server() {
    let c = counters();
    assert_eq!(int(run("srv_conn", &c, &[s("be1/s1")])), Some(1));
    assert_eq!(int(run("srv_conn", &c, &[s("s1")])), None);
}

#[test]
fn integer_argument_is_not_a_counter_name() {
    let c = counters();
    assert!(run("be_conn", &c, &[Arg::Int(1)]).is_none());
}

#[test]
fn ssl_fetches_follow_context() {
    let plain = TestCtx::get("/");
    assert_eq!(boolean(run("ssl_fc", &plain, &[])), Some(false));
    assert!(run("ssl_fc_sni", &plain, &[]).is_none());
    assert_eq!(boolean(run("ssl_fc_has_sni", &plain, &[])), Some(false));
    assert!(run("ssl_fc_alpn", &plain, &[]).is_none());

    let tls = TestCtx {
        ssl: true,
        sni: Some(b"example.com".to_vec()),
        alpn: Some(b"h2".to_vec()),
        ..TestCtx::get("/")
    };
    assert_eq!(boolean(run("ssl_fc", &tls, &[])), Some(true));
    assert_eq!(
        text(run("ssl_fc_sni", &tls, &[])).as_deref(),
        Some("example.com")
    );
    assert_eq!(boolean(run("ssl_fc_has_sni", &tls, &[])), Some(true));
    assert_eq!(text(run("ssl_fc_alpn", &tls, &[])).as_deref(), Some("h2"));
}

#[test]
fn variables_return_stored_value_or_default() {
    let c = TestCtx {
        vars: vec![
            ("txn.n".into(), Sample::Int(5)),
            (
                "txn.empty".into(),
                Sample::Str(std::borrow::Cow::Owned(Vec::new())),
            ),
        ],
        ..TestCtx::get("/")
    };
    assert_eq!(int(run("var", &c, &[s("txn.n")])), Some(5));
    assert_eq!(
        int(run("var", &c, &[s("txn.n"), s("9")])),
        Some(5),
        "stored value wins over default"
    );
    assert!(run("var", &c, &[s("txn.missing")]).is_none());
    assert_eq!(
        text(run("var", &c, &[s("txn.missing"), s("dflt")])).as_deref(),
        Some("dflt")
    );
    assert_eq!(
        text(run("var", &c, &[s("txn.missing"), s("")])).as_deref(),
        Some("")
    );
    assert_eq!(
        text(run("var", &c, &[s("txn.empty"), s("x")])).as_deref(),
        Some("")
    );
}

#[test]
fn constants_produce_their_declared_types() {
    let c = TestCtx::default();
    assert_eq!(boolean(run("always_true", &c, &[])), Some(true));
    assert_eq!(boolean(run("always_false", &c, &[])), Some(false));
    assert_eq!(int(run("int", &c, &[Arg::Int(-3)])), Some(-3));
    assert_eq!(text(run("str", &c, &[s("abc")])).as_deref(), Some("abc"));
    assert_eq!(boolean(run("bool", &c, &[s("1")])), Some(true));
    assert_eq!(boolean(run("bool", &c, &[s("0")])), Some(false));
    assert_eq!(boolean(run("bool", &c, &[s("true")])), Some(true));
    assert_eq!(text(run("bin", &c, &[s("4142")])).as_deref(), Some("AB"));
    assert_eq!(text(run("bin", &c, &[s("")])).as_deref(), Some(""));
    assert_eq!(text(run("meth", &c, &[s("PUT")])).as_deref(), Some("PUT"));
    assert_eq!(
        ip(run("ipv4", &c, &[s("10.0.0.1")]))
            .map(|a| a.to_string())
            .as_deref(),
        Some("10.0.0.1")
    );
    assert_eq!(
        ip(run("ipv6", &c, &[s("::1")]))
            .map(|a| a.to_string())
            .as_deref(),
        Some("::1")
    );
}

#[test]
fn constants_reject_bad_text_at_runtime_without_panicking() {
    let c = TestCtx::default();
    assert!(run("bool", &c, &[s("maybe")]).is_none());
    assert!(run("bin", &c, &[s("4")]).is_none());
    assert!(run("bin", &c, &[s("zz")]).is_none());
    assert!(run("ipv4", &c, &[s("999.1.1.1")]).is_none());
    assert!(run("ipv6", &c, &[s("10.0.0.1")]).is_none());
    assert!(
        run("int", &c, &[s("12")]).is_none(),
        "int(x) needs an integer argument"
    );
}

#[test]
fn date_is_epoch_seconds_plus_offset() {
    let c = TestCtx::default();
    let now = int(run("date", &c, &[])).expect("date");
    let real = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    assert!((now - real).abs() <= 2, "now={now} real={real}");
    let plus = int(run("date", &c, &[Arg::Int(3600)])).expect("date+offset");
    assert!((plus - now - 3600).abs() <= 2);
    let minus = int(run("date", &c, &[Arg::Int(-60)])).expect("negative offset");
    assert!((now - minus - 60).abs() <= 2);
}

#[test]
fn date_units_ms_and_us() {
    let c = TestCtx::default();
    let secs = int(run("date", &c, &[])).expect("secs");
    let ms = int(run("date", &c, &[Arg::Int(0), s("ms")])).expect("ms");
    let us = int(run("date", &c, &[Arg::Int(0), s("us")])).expect("us");
    assert!((ms / 1000 - secs).abs() <= 1);
    assert!((us / 1_000_000 - secs).abs() <= 1);
    assert_eq!(
        int(run("date", &c, &[Arg::Int(2), s("s")]))
            .map(|v| v - secs)
            .map(|d| d.clamp(-1, 3)),
        Some(2)
    );
}

#[test]
fn date_us_is_the_microsecond_part_of_the_second() {
    let c = TestCtx::default();
    let us = int(run("date_us", &c, &[])).expect("date_us");
    assert!((0..1_000_000).contains(&us));
}

#[test]
fn rand_stays_in_range_and_covers_it() {
    let c = TestCtx::default();
    let mut seen = [false; 3];
    for _ in 0..1000 {
        let v = int(run("rand", &c, &[Arg::Int(3)])).expect("rand");
        assert!((0..3).contains(&v));
        seen[v as usize] = true;
    }
    assert!(
        seen.iter().all(|&b| b),
        "1000 draws from 0..3 must hit every value"
    );
    let big = int(run("rand", &c, &[])).expect("rand default");
    assert!((0..(1i64 << 32)).contains(&big));
}

#[test]
fn uuid_v4_and_v7_layout() {
    let c = TestCtx::default();
    let v4 = text(run("uuid", &c, &[])).expect("uuid");
    assert_eq!(v4.len(), 36);
    assert_eq!(&v4[14..15], "4");
    assert!("89ab".contains(&v4[19..20]));
    assert_eq!(v4.matches('-').count(), 4);
    let v7 = text(run("uuid", &c, &[Arg::Int(7)])).expect("uuid7");
    assert_eq!(&v7[14..15], "7");
    assert!("89ab".contains(&v7[19..20]));
    assert_ne!(v4, text(run("uuid", &c, &[])).unwrap());
    assert!(run("uuid", &c, &[Arg::Int(5)]).is_none());
}

#[test]
fn thread_comes_from_the_context_counter() {
    let mut c = TestCtx::default();
    assert!(run("thread", &c, &[]).is_none());
    c.counters.push(("thread".into(), None, 2));
    assert_eq!(int(run("thread", &c, &[])), Some(2));
}

#[test]
fn pid_is_this_process() {
    assert_eq!(
        int(run("pid", &TestCtx::default(), &[])),
        Some(i64::from(std::process::id()))
    );
}

#[test]
fn env_reads_a_variable_that_is_set() {
    let c = TestCtx::default();
    let path = std::env::var("PATH").expect("PATH is set in test runs");
    assert_eq!(
        text(run("env", &c, &[s("PATH")])).as_deref(),
        Some(path.as_str())
    );
    assert!(run("env", &c, &[s("UNIPROXY_SURELY_UNSET_VARIABLE")]).is_none());
}

// --- Frontend connection (7.3.3 `fc_*`) -------------------------------------------------

use uniproxy_acl::ctx::{BackConn, FrontConn, TlsSession};

fn front_ctx(http_major: u8, streams_limit: Option<i64>) -> TestCtx {
    TestCtx {
        front: Some(FrontConn { http_major, received_proxy: false, streams_limit }),
        ..TestCtx::get("/")
    }
}

#[test]
fn front_addresses_are_the_accepted_ones() {
    let c = front_ctx(1, Some(1));
    assert_eq!(ip(run("fc_src", &c, &[])).map(|a| a.to_string()).as_deref(), Some("192.0.2.1"));
    assert_eq!(int(run("fc_src_port", &c, &[])), Some(40000));
    assert_eq!(ip(run("fc_dst", &c, &[])).map(|a| a.to_string()).as_deref(), Some("198.51.100.1"));
    assert_eq!(int(run("fc_dst_port", &c, &[])), Some(80));
    assert_eq!(boolean(run("fc_src_is_local", &c, &[])), Some(false));
    assert_eq!(boolean(run("fc_dst_is_local", &c, &[])), Some(false));
}

#[test]
fn front_addresses_come_from_the_accepted_pair_not_from_src_and_dst() {
    // `set-src` rewrites `src`; `fc_src` keeps the address the client connected from.
    let mut c = TestCtx::get("/");
    c.src = Some("203.0.113.9:1".parse().unwrap());
    assert_eq!(ip(run("src", &c, &[])).map(|a| a.to_string()).as_deref(), Some("203.0.113.9"));
    assert_eq!(ip(run("fc_src", &c, &[])).map(|a| a.to_string()).as_deref(), Some("192.0.2.1"));
    assert_eq!(int(run("fc_src_port", &c, &[])), Some(40000));
    c.accepted = None;
    assert!(run("fc_src", &c, &[]).is_none(), "no accepted pair in this context");
}

#[test]
fn front_http_version_and_error_fields() {
    let c = front_ctx(1, Some(1));
    assert_eq!(int(run("fc_http_major", &c, &[])), Some(1));
    assert_eq!(int(run("fc_err", &c, &[])), Some(0));
    assert_eq!(text(run("fc_err_str", &c, &[])).as_deref(), Some("Success"));
    assert_eq!(text(run("fc_err_name", &c, &[])).as_deref(), Some(""));
    assert_eq!(boolean(run("fc_rcvd_proxy", &c, &[])), Some(false));
    assert_eq!(int(run("fc_settings_streams_limit", &c, &[])), Some(1));
}

#[test]
fn http2_front_connection_has_no_known_stream_limit() {
    let c = front_ctx(2, None);
    assert_eq!(int(run("fc_http_major", &c, &[])), Some(2));
    assert!(run("fc_settings_streams_limit", &c, &[]).is_none());
}

#[test]
fn front_fetches_fail_without_a_front_connection() {
    let c = TestCtx::default();
    for name in [
        "fc_src",
        "fc_src_port",
        "fc_dst",
        "fc_dst_port",
        "fc_src_is_local",
        "fc_dst_is_local",
        "fc_http_major",
        "fc_err",
        "fc_err_str",
        "fc_err_name",
        "fc_rcvd_proxy",
        "fc_settings_streams_limit",
    ] {
        assert!(run(name, &c, &[]).is_none(), "{name}");
    }
}

// --- TLS (7.3.4 `ssl_fc_*`) ---------------------------------------------------------------

fn tls_ctx(session: TlsSession) -> TestCtx {
    TestCtx { ssl: true, tls_session: Some(session), ..TestCtx::get("/") }
}

fn tls13(resumed: bool) -> TlsSession {
    TlsSession {
        protocol: "TLSv1.3",
        cipher: Some("TLS_AES_256_GCM_SHA384"),
        key_bits: Some(256),
        resumed,
        curve: None,
        faults: Default::default(),
    }
}

#[test]
fn ssl_fc_session_fields_describe_the_negotiated_session() {
    let c = tls_ctx(tls13(false));
    assert_eq!(text(run("ssl_fc_protocol", &c, &[])).as_deref(), Some("TLSv1.3"));
    assert_eq!(text(run("ssl_fc_cipher", &c, &[])).as_deref(), Some("TLS_AES_256_GCM_SHA384"));
    assert_eq!(int(run("ssl_fc_alg_keysize", &c, &[])), Some(256));
    assert_eq!(int(run("ssl_fc_use_keysize", &c, &[])), Some(256));
    assert_eq!(boolean(run("ssl_fc_is_resumed", &c, &[])), Some(false));
    assert_eq!(boolean(run("ssl_fc_has_early", &c, &[])), Some(false), "the handshake is complete");
}

#[test]
fn ssl_fc_is_resumed_follows_the_session() {
    let c = tls_ctx(tls13(true));
    assert_eq!(boolean(run("ssl_fc_is_resumed", &c, &[])), Some(true));
}

#[test]
fn ssl_fc_cipher_fields_are_absent_when_the_name_is_unknown() {
    let c = tls_ctx(TlsSession { protocol: "TLSv1.2", cipher: None, key_bits: None, resumed: false, curve: None, faults: Default::default() });
    assert_eq!(text(run("ssl_fc_protocol", &c, &[])).as_deref(), Some("TLSv1.2"));
    assert!(run("ssl_fc_cipher", &c, &[]).is_none());
    assert!(run("ssl_fc_alg_keysize", &c, &[]).is_none());
    assert!(run("ssl_fc_use_keysize", &c, &[]).is_none());
}

#[test]
fn ssl_fc_has_crt_is_the_presence_of_a_client_certificate() {
    let mut c = tls_ctx(tls13(false));
    assert_eq!(boolean(run("ssl_fc_has_crt", &c, &[])), Some(false));
    c.client_cert = Some(vec![1, 2, 3]);
    assert_eq!(boolean(run("ssl_fc_has_crt", &c, &[])), Some(true));
}

#[test]
fn ssl_fc_session_fetches_fail_on_a_plain_connection() {
    let c = TestCtx::get("/");
    for name in [
        "ssl_fc_protocol",
        "ssl_fc_cipher",
        "ssl_fc_alg_keysize",
        "ssl_fc_use_keysize",
        "ssl_fc_has_crt",
        "ssl_fc_has_early",
    ] {
        assert!(run(name, &c, &[]).is_none(), "{name}");
    }
    for name in ["ssl_fc_is_resumed", "ssl_bc_is_resumed"] {
        assert_eq!(boolean(run(name, &c, &[])), Some(false), "{name}");
    }
    assert_eq!(boolean(run("ssl_fc", &c, &[])), Some(false));
}

// --- Backend connection and server (7.3.3 `bc_*`, `srv_*`; 7.3.4 `ssl_bc_*`) -----------------

fn backend_session() -> TlsSession {
    TlsSession {
        protocol: "TLSv1.2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        key_bits: Some(128),
        resumed: false,
        curve: None,
        faults: Default::default(),
    }
}

fn backend(tls: Option<TlsSession>) -> BackConn {
    BackConn {
        server_addr: "10.0.0.5:8080".parse().ok(),
        local_addr: Some("10.0.0.1:50001".parse().unwrap()),
        server_id: 2,
        up: true,
        initial_weight: 10,
        weight: 5,
        reused: true,
        http2_streams: None,
        tls,
    }
}

fn answered(tls: Option<TlsSession>) -> TestCtx {
    TestCtx { backend: Some(backend(tls)), ..TestCtx::get("/") }
}

#[test]
fn backend_fetches_describe_the_server_that_answered() {
    let c = answered(None);
    assert_eq!(ip(run("bc_dst", &c, &[])).map(|a| a.to_string()).as_deref(), Some("10.0.0.5"));
    assert_eq!(int(run("bc_dst_port", &c, &[])), Some(8080));
    assert_eq!(ip(run("bc_src", &c, &[])).map(|a| a.to_string()).as_deref(), Some("10.0.0.1"));
    assert_eq!(int(run("bc_src_port", &c, &[])), Some(50001));
    assert_eq!(int(run("bc_http_major", &c, &[])), Some(1));
    assert_eq!(int(run("bc_settings_streams_limit", &c, &[])), Some(1));
    assert_eq!(boolean(run("bc_reused", &c, &[])), Some(true));
    assert_eq!(int(run("bc_err", &c, &[])), Some(0));
    assert_eq!(text(run("bc_err_str", &c, &[])).as_deref(), Some("Success"));
    assert_eq!(text(run("bc_err_name", &c, &[])).as_deref(), Some(""));
    assert_eq!(int(run("srv_id", &c, &[])), Some(2));
    assert_eq!(boolean(run("srv_is_up", &c, &[])), Some(true));
    assert_eq!(int(run("srv_iweight", &c, &[])), Some(10));
    assert_eq!(int(run("srv_weight", &c, &[])), Some(5));
    let http2 = TestCtx { backend: Some(BackConn { http2_streams: Some(100), ..backend(None) }), ..TestCtx::get("/") };
    assert_eq!(int(run("bc_http_major", &http2, &[])), Some(2));
    assert_eq!(int(run("bc_settings_streams_limit", &http2, &[])), Some(100));
}

#[test]
fn backend_source_is_absent_when_the_socket_has_no_local_address() {
    let mut c = answered(None);
    c.backend.as_mut().unwrap().local_addr = None;
    assert!(run("bc_src", &c, &[]).is_none());
    assert!(run("bc_src_port", &c, &[]).is_none());
    assert_eq!(int(run("bc_dst_port", &c, &[])), Some(8080));
}

#[test]
fn backend_fetches_fail_before_a_backend_answers() {
    let c = TestCtx::get("/");
    for name in [
        "bc_dst",
        "bc_dst_port",
        "bc_src",
        "bc_src_port",
        "bc_http_major",
        "bc_settings_streams_limit",
        "bc_reused",
        "bc_err",
        "bc_err_str",
        "bc_err_name",
        "srv_id",
        "srv_name",
        "srv_is_up",
        "srv_iweight",
        "srv_weight",
        "ssl_bc",
        "ssl_bc_protocol",
        "ssl_bc_alpn",
    ] {
        assert!(run(name, &c, &[]).is_none(), "{name}");
    }
}

#[test]
fn ssl_bc_follows_the_backend_tls_session() {
    let mut c = answered(Some(backend_session()));
    c.backend_alpn = Some(b"http/1.1".to_vec());
    assert_eq!(boolean(run("ssl_bc", &c, &[])), Some(true));
    assert_eq!(text(run("ssl_bc_protocol", &c, &[])).as_deref(), Some("TLSv1.2"));
    assert_eq!(text(run("ssl_bc_cipher", &c, &[])).as_deref(), Some("ECDHE-RSA-AES128-GCM-SHA256"));
    assert_eq!(int(run("ssl_bc_alg_keysize", &c, &[])), Some(128));
    assert_eq!(int(run("ssl_bc_use_keysize", &c, &[])), Some(128));
    assert_eq!(boolean(run("ssl_bc_is_resumed", &c, &[])), Some(false));
    assert_eq!(text(run("ssl_bc_alpn", &c, &[])).as_deref(), Some("http/1.1"));
}

#[test]
fn plain_backend_is_not_ssl_bc() {
    let c = answered(None);
    assert_eq!(boolean(run("ssl_bc", &c, &[])), Some(false));
    assert!(run("ssl_bc_protocol", &c, &[]).is_none());
    assert!(run("ssl_bc_alpn", &c, &[]).is_none());
}

#[test]
fn fc_is_local_says_so_of_an_address_of_this_machine() {
    let mut c = TestCtx::get("/");
    c.accepted = Some(("127.0.0.1:40000".parse().unwrap(), "[::1]:80".parse().unwrap()));
    assert_eq!(boolean(run("fc_src_is_local", &c, &[])), Some(true));
    assert_eq!(boolean(run("fc_dst_is_local", &c, &[])), Some(true));
}
