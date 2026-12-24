//! `be-unpublished` of a backend and `force-be-switch` of a frontend become keys of the routes.

use crate::common::*;

/// A frontend with one host and a backend with the given lines.
fn http_site(frontend_extra: &str, backend_extra: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         {frontend_extra}\
         backend app\n\
         \x20   mode http\n\
         {backend_extra}\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn be_unpublished_in_a_backend_starts_its_route_unpublished() {
    let (cfg, _) = ok(&http_site("", "         be-unpublished\n"));
    assert!(only_proxy(&cfg, "a.example.com").be_unpublished);
    let (cfg, _) = ok(&http_site("", ""));
    assert!(!only_proxy(&cfg, "a.example.com").be_unpublished);
}

#[test]
fn a_listen_section_never_passes_itself_over() {
    let (cfg, _) = ok("listen web\n    mode http\n    bind :8080\n    be-unpublished\n    server s1 10.0.0.1:80\n");
    assert!(!only_proxy(&cfg, "*").be_unpublished);
    ok("listen db\n    mode tcp\n    bind :5432\n    be-unpublished\n    server s1 10.0.0.1:5432\n");
}

#[test]
fn force_be_switch_of_a_frontend_goes_to_the_routes_it_makes() {
    let front = "    acl admin src 10.0.0.0/8\n    force-be-switch if admin\n    force-be-switch unless { hdr(x-a) -m found }\n";
    let (cfg, _) = ok(&http_site(front, ""));
    let site = site(&cfg, "a.example.com");
    assert_eq!(only_proxy(&cfg, "a.example.com").force_be_switch, ["if admin", "unless { hdr(x-a) -m found }"]);
    assert_eq!(site.acls.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["admin"]);
}

#[test]
fn force_be_switch_does_not_belong_into_a_backend() {
    let d = fail(&http_site("", "    force-be-switch if TRUE\n"));
    assert!(d.iter().any(|x| x.message.contains("force-be-switch") && x.message.contains("backend")), "{d:#?}");
}

#[test]
fn a_tcp_backend_cannot_be_unpublished() {
    let d = fail("frontend db\n    mode tcp\n    bind :5432\n    default_backend pg\nbackend pg\n    mode tcp\n    be-unpublished\n    server s1 10.0.0.1:5432\n");
    assert!(d.iter().any(|x| x.line == 7 && x.message.contains("be-unpublished")), "{d:#?}");
}
