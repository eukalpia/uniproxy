//! `hdr_ip` (and `req.`, `res.`, `shdr_ip`), `base32+src`, `url32+src`, `baseq` (HAProxy
//! 7.3.6).
//!
//! Rules under test:
//! - A header value is an address when it is an IPv4 address, optionally followed by `:port`
//!   (0 to 65535, dropped), or an IPv6 address, bracketed or not. Anything else never matches.
//! - Occurrences are selected as for `hdr`: no argument is the last one.
//! - `+src` fetches end in the client address: 4 bytes for IPv4, 16 for IPv6.

use std::net::IpAddr;

use crate::fetch_common;

use fetch_common::{def, i, int, run, s, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::{Arg, Sample};

/// The address `hdr_ip(name)` gives for a single header `name: value`.
fn ip_of(value: &str) -> Option<IpAddr> {
    let c = TestCtx::get("/").header("X-F", value);
    match run("hdr_ip", &c, &[s("x-f")]) {
        None => None,
        Some(Sample::Ip(ip)) => Some(ip),
        Some(other) => panic!("expected ip, got {other:?}"),
    }
}

/// Every value the ACL iteration gives, as text.
fn each_ips(c: &TestCtx, name: &str, args: &[Arg]) -> Vec<String> {
    let mut out = Vec::new();
    let c: &dyn uniproxy_acl::ctx::Ctx = c;
    let each = def(name).each.expect("hdr_ip iterates");
    each(c, args, &mut |sample| {
        match sample {
            Sample::Ip(ip) => out.push(ip.to_string()),
            other => panic!("expected ip, got {other:?}"),
        }
        // false: keep iterating (true stops at the first match)
        false
    });
    out
}

#[test]
fn plain_ipv4_and_ipv4_with_port_are_addresses() {
    assert_eq!(ip_of("192.0.2.7"), Some("192.0.2.7".parse().unwrap()));
    assert_eq!(ip_of("192.0.2.7:8080"), Some("192.0.2.7".parse().unwrap()));
    assert_eq!(ip_of("192.0.2.7:0"), Some("192.0.2.7".parse().unwrap()));
    assert_eq!(ip_of("192.0.2.7:65535"), Some("192.0.2.7".parse().unwrap()));
}

#[test]
fn ipv4_port_out_of_range_or_not_decimal_is_not_an_address() {
    assert_eq!(ip_of("192.0.2.7:65536"), None);
    assert_eq!(ip_of("192.0.2.7:123456"), None);
    assert_eq!(ip_of("192.0.2.7:"), None);
    assert_eq!(ip_of("192.0.2.7:x"), None);
    assert_eq!(ip_of("192.0.2.7:-1"), None);
    assert_eq!(ip_of("192.0.2.7:80:90"), None);
}

#[test]
fn ipv6_is_an_address_bracketed_or_not() {
    let v6: IpAddr = "2001:db8::5".parse().unwrap();
    assert_eq!(ip_of("2001:db8::5"), Some(v6));
    assert_eq!(ip_of("[2001:db8::5]"), Some(v6));
    assert_eq!(ip_of("::1"), Some("::1".parse().unwrap()));
    // A port after a bracketed IPv6 address is not one of the accepted forms.
    assert_eq!(ip_of("[2001:db8::5]:80"), None);
}

#[test]
fn names_and_truncated_or_oversized_values_are_not_addresses() {
    for value in ["", "unknown", "1.2.3", "256.1.1.1", "[", "]", "[2001:db8::5", "1.2.3.4]", ":::"] {
        assert_eq!(ip_of(value), None, "value {value:?}");
    }
    let long = "1".repeat(100_000);
    assert_eq!(ip_of(&long), None);
    let long_v6 = format!("[{}]", "a:".repeat(50_000));
    assert_eq!(ip_of(&long_v6), None);
}

#[test]
fn non_utf8_bytes_are_not_an_address() {
    let mut c = TestCtx::get("/");
    c.headers.push((b"X-F".to_vec(), vec![b'1', 0xff, b'.', b'2']));
    assert!(run("hdr_ip", &c, &[s("x-f")]).is_none());
}

#[test]
fn occurrence_selects_the_comma_part_like_hdr() {
    let c = TestCtx::get("/")
        .header("X-F", "10.0.0.1, 2001:db8::5")
        .header("X-F", "junk, 192.0.2.9:443");
    let ip = |args: &[Arg]| match run("hdr_ip", &c, args) {
        Some(Sample::Ip(ip)) => Some(ip.to_string()),
        None => None,
        other => panic!("{other:?}"),
    };
    // Default: the last comma part of the last header.
    assert_eq!(ip(&[s("x-f")]).as_deref(), Some("192.0.2.9"));
    assert_eq!(ip(&[s("x-f"), i(1)]).as_deref(), Some("10.0.0.1"));
    assert_eq!(ip(&[s("x-f"), i(-4)]).as_deref(), Some("10.0.0.1"));
    assert_eq!(ip(&[s("x-f"), i(-3)]).as_deref(), Some("2001:db8::5"));
    assert_eq!(ip(&[s("x-f"), i(2)]).as_deref(), Some("2001:db8::5"));
    assert_eq!(ip(&[s("x-f"), i(0)]), None);
    assert_eq!(ip(&[s("x-f"), i(9)]), None);
}

#[test]
fn last_value_that_is_not_an_address_gives_no_sample() {
    let c = TestCtx::get("/").header("X-F", "192.0.2.9, unknown");
    assert_eq!(run("hdr_ip", &c, &[s("x-f")]).map(|_| ()), None);
    assert_eq!(text(run("hdr", &c, &[s("x-f")])).as_deref(), Some("unknown"));
}

#[test]
fn acl_iteration_checks_every_address_of_the_header() {
    let c = TestCtx::get("/")
        .header("X-F", "10.0.0.1, unknown, 2001:db8::5")
        .header("X-F", "192.0.2.9:80");
    assert_eq!(
        each_ips(&c, "hdr_ip", &[s("x-f")]),
        vec!["10.0.0.1", "2001:db8::5", "192.0.2.9"]
    );
    assert_eq!(each_ips(&c, "hdr_ip", &[s("x-f"), i(-1)]), vec!["192.0.2.9"]);
    assert!(each_ips(&c, "hdr_ip", &[]).is_empty());
}

#[test]
fn response_and_shdr_read_the_response_headers() {
    let mut c = TestCtx::get("/").header("X-F", "10.0.0.1");
    c.res_headers.push((b"X-R".to_vec(), b"198.51.100.4".to_vec()));
    assert_eq!(
        run("res.hdr_ip", &c, &[s("x-r")]).map(|x| matches!(x, Sample::Ip(_))),
        Some(true)
    );
    assert!(run("shdr_ip", &c, &[s("x-f")]).is_none());
    assert!(run("hdr_ip", &c, &[s("x-r")]).is_none());
    assert_eq!(
        each_ips(&c, "shdr_ip", &[s("x-r")]),
        vec!["198.51.100.4"]
    );
}

#[test]
fn base32_src_is_the_hash_then_the_client_ipv4_address() {
    let c = TestCtx::get("/a/b?x=1").header("Host", "example.com");
    let base = run("base32", &c, &[]);
    let hash = int(base).expect("base32") as u32;
    match run("base32+src", &c, &[]) {
        Some(Sample::Bin(b)) => {
            assert_eq!(b.len(), 8);
            assert_eq!(&b[..4], &hash.to_be_bytes());
            assert_eq!(&b[4..], &[192, 0, 2, 1]);
        }
        other => panic!("expected binary, got {other:?}"),
    }
}

#[test]
fn url32_src_is_the_hash_then_the_client_ipv6_address() {
    let mut c = TestCtx::get("/a?b").header("Host", "example.com");
    c.src = Some("[2001:db8::1]:40000".parse().unwrap());
    let hash = int(run("url32", &c, &[])).expect("url32") as u32;
    match run("url32+src", &c, &[]) {
        Some(Sample::Bin(b)) => {
            assert_eq!(b.len(), 20);
            assert_eq!(&b[..4], &hash.to_be_bytes());
            assert_eq!(&b[4..], &"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        other => panic!("expected binary, got {other:?}"),
    }
}

#[test]
fn src_composites_need_a_host_header_and_a_source() {
    let no_host = TestCtx::get("/a");
    assert!(run("base32+src", &no_host, &[]).is_none());
    assert!(run("url32+src", &no_host, &[]).is_none());
    let mut no_src = TestCtx::get("/a").header("Host", "example.com");
    no_src.src = None;
    assert!(run("base32+src", &no_src, &[]).is_none());
    assert!(run("url32+src", &no_src, &[]).is_none());
}

#[test]
fn baseq_is_host_then_path_with_query() {
    let c = TestCtx::get("/a/b?x=1&y=2").header("Host", "example.com");
    assert_eq!(text(run("baseq", &c, &[])).as_deref(), Some("example.com/a/b?x=1&y=2"));
    let plain = TestCtx::get("/a/b").header("Host", "example.com");
    assert_eq!(text(run("baseq", &plain, &[])).as_deref(), Some("example.com/a/b"));
    assert!(run("baseq", &TestCtx::get("/a"), &[]).is_none());
}
