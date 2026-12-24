//! `option checkcache` of a backend: `checkcache` of its route.

use crate::common::*;

fn app(backend: &str) -> String {
    format!(
        "frontend web\n\x20   bind :8080\n\x20   mode http\n\x20   acl h hdr(host) -i a.example.com\n\x20   use_backend app if h\nbackend app\n\x20   mode http\n{backend}    server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn the_option_comes_across() {
    let (cfg, _) = ok(&app("    option checkcache\n"));
    assert!(only_proxy(&cfg, "a.example.com").checkcache);
    let (cfg, _) = ok(&app(""));
    assert!(!only_proxy(&cfg, "a.example.com").checkcache);
}
