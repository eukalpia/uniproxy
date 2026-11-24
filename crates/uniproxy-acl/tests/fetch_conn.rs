//! Layer 4 / TLS / internal-state / constant / time / variable fetches (7.3.2–7.3.4).

mod fetch_common;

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
fn src_is_local_is_loopback_approximation() {
    // Documented approximation: HAProxy asks the kernel whether the address is configured
    // on a local interface. The Ctx has no interface list, so loopback addresses count as
    // local and every other address counts as remote.
    let mut c = TestCtx::get("/");
    c.src = Some("127.0.0.1:1".parse().unwrap());
    assert_eq!(boolean(run("src_is_local", &c, &[])), Some(true));
    c.src = Some("[::1]:1".parse().unwrap());
    assert_eq!(boolean(run("src_is_local", &c, &[])), Some(true));
    c.src = Some("[::ffff:127.0.0.1]:1".parse().unwrap());
    assert_eq!(boolean(run("src_is_local", &c, &[])), Some(true));
    c.src = Some("192.0.2.1:1".parse().unwrap());
    assert_eq!(boolean(run("src_is_local", &c, &[])), Some(false));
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
