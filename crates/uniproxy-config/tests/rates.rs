//! Limits on how fast clients come and on compression: `limits.max_*_per_second` and the rest, and
//! those of one listener.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ByteSize, Limits};

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

#[test]
fn nothing_is_limited_by_default() {
    let c = from_yaml(SITE, "t.yaml").unwrap();
    let l = &c.limits;
    assert_eq!((l.max_connections_per_second, l.max_sessions_per_second, l.max_tls_per_second), (0, 0, 0));
    assert_eq!((l.max_tls_connections, l.max_compression_rate, l.max_compression_cpu), (None, None, 100));
    assert_eq!((c.listen.http_opts.max_connections, c.listen.http_opts.max_connections_per_second), (None, None));
}

#[test]
fn every_limit_is_read() {
    let src = format!(
        "limits: {{max_tls_connections: 7, max_connections_per_second: 1000, max_sessions_per_second: 900, max_tls_per_second: 200, max_compression_rate: 5m, max_compression_cpu: 80}}\n\
         listen: {{https: {{address: \":443\", max_connections: 50, max_connections_per_second: 5}}}}\n{SITE}\
         tcp:\n  - {{listen: \":5432\", to: \"a:1\", max_connections_per_second: 3}}\n"
    );
    let c = from_yaml(&src, "t.yaml").unwrap();
    let expected = Limits {
        max_tls_connections: Some(7),
        max_connections_per_second: 1000,
        max_sessions_per_second: 900,
        max_tls_per_second: 200,
        max_compression_rate: Some(ByteSize(5 << 20)),
        max_compression_cpu: 80,
        ..Limits::default()
    };
    assert_eq!(c.limits, expected);
    let https = &c.listen.https_opts;
    assert_eq!((https.max_connections, https.max_connections_per_second), (Some(50), Some(5)));
    assert_eq!(c.tcp[0].max_connections_per_second, Some(3));
}

#[test]
fn zero_and_other_nonsense_is_refused_where_it_stands() {
    for (bad, says) in [
        ("limits: {max_tls_per_second: 0}", "max_tls_per_second"),
        ("limits: {max_connections_per_second: 10000001}", "max_connections_per_second"),
        ("limits: {max_compression_cpu: 101}", "max_compression_cpu"),
        ("limits: {max_compression_rate: fast}", "fast"),
        ("listen: {http: {address: \":80\", max_connections: 0}}", "max_connections"),
        ("listen: {admin: {address: \"127.0.0.1:9\", max_connections: 5}}", "listen.http"),
        ("tcp: [{listen: {address: \":1\", max_connections: 5}, to: \"a:1\"}]", "рядом с listen"),
    ] {
        let errs = from_yaml(&format!("{bad}\n{SITE}"), "t.yaml").expect_err(bad);
        assert!(errs.len() == 1 && errs[0].line == 1 && errs[0].message.contains(says), "{bad}: {errs:?}");
    }
}
