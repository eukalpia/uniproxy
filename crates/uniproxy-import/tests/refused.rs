//! What UniProxy does not take is told of at the line of haproxy.cfg that says it.

use crate::common::*;
use uniproxy_import::{OWN_BUG, Severity};

fn site(front: &str, back: &str) -> String {
    format!("frontend web\n    bind :80\n    mode http\n{front}    default_backend app\nbackend app\n    mode http\n{back}    server s1 10.0.0.1:80\n")
}

#[test]
fn a_word_that_goes_over_as_it_is_has_its_line() {
    for (front, back, line, needle) in [
        ("    log nowhere:x local0\n", "", 4, "log"),
        ("    log 127.0.0.1:514 local0 loudly\n", "", 4, "loudly"),
        ("    unique-id-format x\n    unique-id-header \"X Id\"\n", "", 5, "X Id"),
        ("    capture request header \"a b\" len 9\n", "", 4, "a b"),
        ("    compression algo gzip\n    compression type nothing\n", "", 5, "nothing"),
        ("", "    cookie SRV insert domain /\n", 7, "/"),
    ] {
        let d = fail(&site(front, back));
        assert!(has_error(&d, line, needle), "{front}{back}: {d:#?}");
        assert!(d.iter().filter(|d| d.severity == Severity::Error).all(|d| d.line > 0 && !d.message.starts_with(OWN_BUG)), "{d:#?}");
    }
}

/// With the first error the section is gone, and those who name it need not hear of that.
#[test]
fn what_follows_from_an_error_is_not_told() {
    let src = site("    use_backend app if { path /x }\n", "    cookie SRV insert domain /\n");
    let errors: Vec<_> = fail(&src).into_iter().filter(|d| d.severity == Severity::Error).collect();
    assert_eq!(errors.len(), 1, "{errors:#?}");
}

#[test]
fn a_word_that_stands_in_several_lines_names_them() {
    let d = fail(&site("    capture request header \"a b\" len 9\n    capture response header \"a b\" len 9\n", ""));
    assert!(d.iter().any(|d| d.line == 4 && d.message.contains("есть в строках: 5")), "{d:#?}");
}

#[test]
fn addresses_of_logs_are_listeners_too() {
    let logs = |lines: &str| format!("log-forward in\n{lines}    log 10.0.0.2:514 local0\n{}", site("", ""));
    let d = fail(&logs("    dgram-bind 10.0.0.1:514,10.0.0.1:514\n"));
    assert!(has_error(&d, 2, "уже есть"), "{d:#?}");
    let d = fail(&logs("    bind 10.0.0.1:80\n"));
    assert!(d.iter().any(|d| d.message.contains("log-forward in") && d.message.contains("конфликтуют")), "{d:#?}");
    ok(&logs("    bind 10.0.0.1:514\n    dgram-bind 10.0.0.1:514\n"));
}

#[test]
fn times_are_no_longer_than_uniproxy_takes() {
    for line in ["timeout server 40000d", "timeout server 99999999h"] {
        assert!(has_error(&fail(&site("", &format!("    {line}\n"))), 7, "100 лет"), "{line}");
    }
    let cache = |lines: &str| format!("cache small\n    total-max-size 1\n{lines}{}", site("    http-request cache-use small\n    http-response cache-store small\n", ""));
    assert!(has_error(&fail(&cache("    max-age 18446744073709551615\n")), 3, "max-age"));
    // Zero is the default of HAProxy.
    let (cfg, _) = ok(&cache("    max-object-size 0\n"));
    assert_eq!(cfg.sites[0].cache.as_ref().unwrap().max_object.0, 4096);
}

/// The import of `tests/fixtures/odd/<name>` with another line in the place of `from`, and that line's number.
fn changed(name: &str, from: &str, to: &str) -> (usize, uniproxy_import::Conversion) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/odd");
    let src = std::fs::read_to_string(dir.join(name)).unwrap();
    let at = src.lines().position(|l| l.trim() == from).unwrap_or_else(|| panic!("{name}: no line {from}"));
    let lines: Vec<&str> = src.lines().enumerate().map(|(i, l)| if i == at { to } else { l }).collect();
    (at + 1, uniproxy_import::convert(&lines.join("\n"), name, Some(&dir)))
}

/// What two lines say together, and what one says of a place that is not there.
#[test]
fn what_does_not_go_together_is_an_error_at_its_line() {
    for (name, from, to, needle) in [
        ("process.cfg", "ocsp-update.maxdelay 3600", "ocsp-update.maxdelay 7", "mindelay больше maxdelay"),
        ("process.cfg", "server far 10.0.0.20:514 log-proto octet-count", "server far 10.0.0.20:514\nserver far 10.0.0.21:514", "уже есть"),
        ("process.cfg", "pass-header X-A if odd", "pass-header X/A if odd", "pass-header"),
        ("process.cfg", "load crt \"c.pem\" acme le domains \"c.example.com,www.c.example.com\" alias \"c\"", "load crt \"c.pem\" acme le domains \"c.example.com,c.example.com\" alias \"c\"", "уже есть в domains"),
        ("tcp.cfg", "server r1 10.0.2.1:6379 check", "server r1 /run/r1.sock check", "нужны и addr, и port"),
        ("tcp.cfg", "peer edge", "peer edge\npeer edge", "уже есть"),
        ("http.cfg", "server b1 10.0.3.1:80 socks4 10.0.9.9:1080", "server b1 [::1]:80 socks4 10.0.9.9:1080", "SOCKS4"),
        ("http.cfg", "type httpchk HEAD /deep", "type httpchk HEAD *", "OPTIONS"),
    ] {
        let (line, c) = changed(name, from, to);
        // (The second of two lines, where there are two.)
        let line = line + to.matches('\n').count();
        assert!(has_error(&c.diagnostics, line, needle), "{to}: {:#?}", c.diagnostics.iter().filter(|d| d.severity == Severity::Error).collect::<Vec<_>>());
    }
    let (_, c) = changed("tcp.cfg", "localpeer edge", "localpeer nobody");
    assert!(c.diagnostics.iter().any(|d| d.line > 0 && d.message.contains("nobody")), "{:#?}", c.diagnostics);
    let (line, c) = changed("process.cfg", "server g1 10.0.0.41:12345 check inter 5s", "server g1 10.0.0.41:12345\nserver g2 10.0.0.41:12345");
    assert!(c.yaml.is_some() && has_warning(&c.diagnostics, line + 1, "g2"), "{:#?}", c.diagnostics);
}

/// One certificate for a host, whichever of the frontends asks for it.
#[test]
fn a_host_with_two_certificates_of_acme_is_an_error() {
    let (_, c) = changed("process.cfg", "use_backend php if { hdr(host) -i c.example.com } or sub", "default_backend php");
    assert!(c.yaml.is_none() && c.diagnostics.iter().any(|d| d.line > 0 && d.message.contains("получает сертификат хоста один раз")), "{:#?}", c.diagnostics);
}

#[test]
fn what_is_carried_over_is_not_said_to_be_left_out() {
    let (line, c) = changed("process.cfg", "tune.comp.maxlevel 5", "tune.comp.maxlevel 6");
    assert!(c.yaml.is_some() && !c.diagnostics.iter().any(|d| d.line == line), "{:#?}", c.diagnostics);
}
