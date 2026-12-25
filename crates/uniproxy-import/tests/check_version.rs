//! The HTTP version of a check's request: `option httpchk <method> <uri> <version>` and
//! `http-check send ver`. UniProxy sends HTTP/1.0 or HTTP/1.1; another version is an error.

use crate::common::*;

fn http_app(backend: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}    server s1 10.0.0.1:8080 check\n"
    )
}

#[test]
fn option_httpchk_takes_the_version_of_its_request_line() {
    let (cfg, _) = ok(&http_app("    option httpchk GET /up HTTP/1.0\n"));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!((h.method.as_str(), h.path.as_deref(), h.version.as_deref()), ("GET", Some("/up"), Some("HTTP/1.0")));
}

#[test]
fn http_check_send_ver_sets_the_version_of_the_request() {
    let backend = "    option httpchk\n\
                   \x20   http-check send meth GET uri /up ver HTTP/1.0\n\
                   \x20   http-check expect status 200\n";
    let (cfg, _) = ok(&http_app(backend));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!(h.version.as_deref(), Some("HTTP/1.0"));
    assert_eq!(h.expect.len(), 1);
}

#[test]
fn a_version_that_uniproxy_does_not_send_is_an_error_with_its_line() {
    let src = http_app("    option httpchk GET /up HTTP/2.0\n");
    let d = fail(&src);
    assert!(has_error(&d, 8, "HTTP/1.0 или HTTP/1.1"), "{d:#?}");
}

#[test]
fn http_check_send_ver_of_another_version_is_an_error() {
    let src = http_app("    option httpchk\n    http-check send meth GET uri /up ver HTTP/1.2\n");
    let d = fail(&src);
    assert!(d.iter().any(|x| x.message.contains("HTTP/1.0 или HTTP/1.1")), "{d:#?}");
}
