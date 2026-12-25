//! What a check sends when the configuration says nothing, as HAProxy sends it: HTTP/1.0 and no
//! Host header, unless `host` or `ver` is given. A check of another request keeps its own.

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
fn option_httpchk_alone_sends_http_1_0_and_no_host() {
    let (cfg, _) = ok(&http_app("    option httpchk\n"));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!(h.version.as_deref(), Some("HTTP/1.0"));
    assert_eq!(h.host.as_deref(), Some(""));
    assert_eq!(h.method, "OPTIONS");
}

#[test]
fn option_httpchk_with_a_host_keeps_it() {
    let (cfg, _) = ok(&http_app("    option httpchk GET /up HTTP/1.1 www.example.com\n"));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!((h.version.as_deref(), h.host.as_deref()), (Some("HTTP/1.1"), Some("www.example.com")));
}

#[test]
fn an_http_check_send_without_ver_or_host_is_http_1_0_without_host() {
    let backend = "    option httpchk\n\
                   \x20   http-check send meth GET uri /up\n\
                   \x20   http-check expect status 200\n";
    let (cfg, _) = ok(&http_app(backend));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!((h.version.as_deref(), h.host.as_deref()), (Some("HTTP/1.0"), Some("")));
}
