//! Parsing of the `log` directive, names of facilities/levels/formats, and sample ranges.

use std::net::SocketAddr;

use uniproxy_syslog::{Destination, Facility, Format, Level, LogDirective, SampleSpec};

fn parse(s: &str) -> LogDirective {
    LogDirective::parse(s).unwrap_or_else(|e| panic!("{s:?} should parse: {e}"))
}

/// The address that datagrams go to.
fn udp_to(s: &str) -> String {
    match parse(s).destination {
        Destination::Udp(server) => server.addr().expect("an address").to_string(),
        other => panic!("expected udp destination, got {other:?}"),
    }
}

fn parse_err(s: &str) {
    assert!(LogDirective::parse(s).is_err(), "{s:?} should be rejected");
}

#[test]
fn defaults_are_len_1024_rfc3164_debug_and_minlevel_emerg() {
    let d = parse("127.0.0.1 local0");
    assert_eq!(d.len, 1024);
    assert_eq!(d.format, Format::Rfc3164);
    assert_eq!(d.level, Level::Debug);
    assert_eq!(d.minlevel, Level::Emerg);
    assert!(d.sample.is_none());
}

#[test]
fn bare_ip_defaults_to_udp_port_514() {
    assert_eq!(udp_to("192.0.2.10 local0"), "192.0.2.10:514");
}

#[test]
fn bare_ip_with_port_and_bracketed_ipv6() {
    assert_eq!(udp_to("127.0.0.1:10514 daemon"), "127.0.0.1:10514");
    assert_eq!(udp_to("[::1]:1514 daemon"), "[::1]:1514");
    assert_eq!(udp_to("::1 daemon"), "[::1]:514");
}

#[test]
fn udp_prefixes_parse_to_udp() {
    for spec in ["udp@127.0.0.1:514 daemon", "udp4@127.0.0.1:514 daemon"] {
        assert_eq!(udp_to(spec), "127.0.0.1:514");
    }
    assert_eq!(udp_to("udp6@[::1]:514 daemon"), "[::1]:514");
    parse_err("udp6@127.0.0.1:514 daemon");
}

#[test]
fn tcp_prefix_parses_to_tcp() {
    let d = parse("tcp@127.0.0.1:6514 daemon");
    match d.destination {
        Destination::Tcp(server) => assert_eq!(server.addr(), Some("127.0.0.1:6514".parse::<SocketAddr>().unwrap())),
        other => panic!("expected tcp destination, got {other:?}"),
    }
    parse_err("tcp4@[::1]:6514 daemon");
}

/// Whether the system knows the name is seen when the target is opened.
#[test]
fn a_name_is_kept_as_it_is_written() {
    for (spec, is) in [("udp@logs.invalid daemon", "logs.invalid:514"), ("tcp@logs.invalid:6514 daemon", "logs.invalid:6514"), ("logs.invalid daemon", "logs.invalid:514")] {
        let of = parse(spec).destination;
        let server = of.server().unwrap();
        assert_eq!((server.to_string().as_str(), server.addr()), (is, None));
    }
    parse_err("udp@logs.invalid:x daemon");
    parse_err("udp@:514 daemon");
}

#[test]
fn unix_socket_path_forms() {
    assert_eq!(
        parse("unix:/dev/log local0").destination,
        Destination::Unix("/dev/log".into())
    );
    assert_eq!(
        parse("/dev/log local0").destination,
        Destination::Unix("/dev/log".into())
    );
    parse_err("unix:relative/path local0");
}

#[test]
fn stdout_stderr_and_fd_aliases() {
    assert_eq!(
        parse("stdout format raw daemon").destination,
        Destination::Stdout
    );
    assert_eq!(
        parse("stderr format raw daemon").destination,
        Destination::Stderr
    );
    assert_eq!(
        parse("fd@1 format raw daemon").destination,
        Destination::Stdout
    );
    assert_eq!(
        parse("fd@2 format raw daemon").destination,
        Destination::Stderr
    );
    parse_err("fd@7 format raw daemon");
}

#[test]
fn ring_target_keeps_its_name() {
    assert_eq!(
        parse("ring@events format raw daemon").destination,
        Destination::Ring("events".into())
    );
    parse_err("ring@ format raw daemon");
}

#[test]
fn len_bounds_are_80_to_65535() {
    assert_eq!(parse("127.0.0.1 len 80 local0").len, 80);
    assert_eq!(parse("127.0.0.1 len 65535 local0").len, 65535);
    parse_err("127.0.0.1 len 79 local0");
    parse_err("127.0.0.1 len 65536 local0");
    parse_err("127.0.0.1 len abc local0");
}

#[test]
fn format_names_parse_and_unknown_is_rejected() {
    let cases = [
        ("local", Format::Local),
        ("rfc3164", Format::Rfc3164),
        ("rfc5424", Format::Rfc5424),
        ("priority", Format::Priority),
        ("short", Format::Short),
        ("timed", Format::Timed),
        ("iso", Format::Iso),
        ("raw", Format::Raw),
    ];
    for (name, format) in cases {
        assert_eq!(
            parse(&format!("127.0.0.1 format {name} local0")).format,
            format
        );
        assert_eq!(name.parse::<Format>().unwrap(), format);
    }
    parse_err("127.0.0.1 format json local0");
}

#[test]
fn all_24_facilities_parse_with_rfc_numbers() {
    let names = [
        "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "auth2",
        "ftp", "ntp", "audit", "alert", "cron2", "local0", "local1", "local2", "local3", "local4",
        "local5", "local6", "local7",
    ];
    for (value, name) in names.iter().enumerate() {
        let f: Facility = name.parse().unwrap();
        assert_eq!(f.value() as usize, value, "facility {name}");
        assert_eq!(parse(&format!("127.0.0.1 {name}")).facility, f);
    }
    parse_err("127.0.0.1 local8");
    parse_err("127.0.0.1 authpriv");
}

#[test]
fn levels_parse_and_follow_rfc_numbers() {
    let names = [
        "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
    ];
    for (value, name) in names.iter().enumerate() {
        let l: Level = name.parse().unwrap();
        assert_eq!(l as usize, value, "level {name}");
    }
    let d = parse("127.0.0.1 local0 warning notice");
    assert_eq!(d.level, Level::Warning);
    assert_eq!(d.minlevel, Level::Notice);
    parse_err("127.0.0.1 local0 error");
    parse_err("127.0.0.1 local0 info warn");
}

#[test]
fn facility_is_required() {
    parse_err("127.0.0.1");
    parse_err("127.0.0.1 info");
}

#[test]
fn keywords_follow_haproxy_order_len_format_sample_then_facility() {
    let d = parse("127.0.0.1:514 len 2048 format rfc5424 sample 1,3-4:5 local0 info notice");
    assert_eq!(d.len, 2048);
    assert_eq!(d.format, Format::Rfc5424);
    assert!(d.sample.is_some());
    assert_eq!(d.facility.value(), 16);
    assert_eq!(d.level, Level::Info);
    assert_eq!(d.minlevel, Level::Notice);
    parse_err("127.0.0.1 format rfc5424 len 2048 local0");
    parse_err("127.0.0.1 local0 info notice extra");
}

#[test]
fn global_and_to_are_not_target_lines() {
    parse_err("global local0");
}

#[test]
fn sample_ranges_parse() {
    let s = SampleSpec::parse("1,3-4:5").unwrap();
    assert_eq!(s.size(), 5);
    assert_eq!(s.ranges(), &[(1, 1), (3, 4)]);
}

#[test]
fn sample_ranges_are_sorted_by_low_limit() {
    let s = SampleSpec::parse("6,1-2,4:7").unwrap();
    assert_eq!(s.ranges(), &[(1, 2), (4, 4), (6, 6)]);
}

#[test]
fn sample_rejects_bad_specs() {
    let bad = [
        "",          // nothing
        "1,3-4",     // missing size
        "0:5",       // zero range
        "3-3:5",     // HAProxy needs high > low for a range
        "4-2:5",     // reversed
        "1:0",       // zero size
        "1:5:6",     // junk after the size
        "5:3",       // size smaller than the largest high limit
        "1-3,2:5",   // overlapping ranges
        "2-3,1-5:6", // a later range that contains an earlier one
        "1,:3",      // empty range
        "a:5",       // not a number
    ];
    for spec in bad {
        assert!(
            SampleSpec::parse(spec).is_err(),
            "{spec:?} should be rejected"
        );
    }
}

#[test]
fn sample_accepts_size_equal_to_largest_high() {
    assert!(SampleSpec::parse("1,5:5").is_ok());
}
