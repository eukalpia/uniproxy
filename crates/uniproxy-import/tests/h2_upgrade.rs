//! `option disable-h2-upgrade`: UniProxy never switches to HTTP/2 by `Upgrade: h2c`, so the option
//! is accepted and says so, with no error.

use crate::common::*;
use uniproxy_import::Severity;

#[test]
fn option_disable_h2_upgrade_is_a_warning_that_changes_nothing() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   option disable-h2-upgrade\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (_, d) = ok(src);
    let w: Vec<_> = d.iter().filter(|x| x.line == 4).collect();
    assert_eq!(w.len(), 1, "{d:#?}");
    assert_eq!(w[0].severity, Severity::Warning);
    assert!(w[0].message.contains("h2c"), "{d:#?}");
}
