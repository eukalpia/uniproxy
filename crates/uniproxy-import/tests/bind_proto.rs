//! `bind ... proto h1|h2`: the listener keeps one HTTP protocol (`listen` object form `proto`).

use crate::common::*;
use uniproxy_config::model::HttpProto;

fn src(bind: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind {bind}\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn bind_proto_h1_and_h2_are_the_listeners_protocol() {
    let (cfg, _) = ok(&src(":8080 proto h1"));
    assert_eq!(cfg.listen.http_opts.proto, Some(HttpProto::H1));
    let (cfg, _) = ok(&src(":8080 proto h2"));
    assert_eq!(cfg.listen.http_opts.proto, Some(HttpProto::H2));
}

#[test]
fn bind_without_proto_keeps_both() {
    let (cfg, _) = ok(&src(":8080"));
    assert_eq!(cfg.listen.http_opts.proto, None);
}

#[test]
fn bind_proto_of_another_name_is_an_error_with_its_line() {
    let d = fail(&src(":8080 proto h3"));
    assert!(has_error(&d, 2, "h1 и h2"), "{d:#?}");
}
