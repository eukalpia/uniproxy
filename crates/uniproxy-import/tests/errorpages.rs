//! Error pages: `http-errors NAME` sections (http_errors) and `errorfiles NAME` on a site.
use crate::common;
use common::*;
use std::path::PathBuf;
use uniproxy_config::model::*;

fn site_with(front: &str) -> String {
    format!(
        "http-errors pages\n\
         \x20   errorfile 503 /etc/haproxy/503.http\n\
         \x20   errorloc 404 /missing\n\
         \x20   errorloc303 500 https://status.example.com\n\
         frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         {front}\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn errors_section_becomes_http_errors_and_site_imports_it() {
    let (cfg, _) = ok(&site_with("    errorfiles pages\n"));
    assert_eq!(site(&cfg, "a.example.com").errorfiles.as_deref(), Some("pages"));
    let e = cfg.http_errors.iter().find(|e| e.name == "pages").expect("секция pages");
    assert_eq!(e.entries[0], ErrorEntry { code: 503, action: ErrorAction::File(PathBuf::from("/etc/haproxy/503.http")) });
    assert_eq!(e.entries[1], ErrorEntry { code: 404, action: ErrorAction::Loc { url: "/missing".into(), code: 302 } });
    assert_eq!(e.entries[2], ErrorEntry { code: 500, action: ErrorAction::Loc { url: "https://status.example.com".into(), code: 303 } });
}

#[test]
fn errorfiles_naming_a_missing_section_is_error() {
    let d = fail(&site_with("    errorfiles nope\n"));
    assert!(has_error(&d, 9, "nope"), "{d:#?}");
}

#[test]
fn other_directives_inside_errors_section_are_refused() {
    let src = site_with("").replace("http-errors pages\n", "http-errors pages\n    timeout connect 1s\n");
    let d = fail(&src);
    assert!(has_error(&d, 2, "timeout"), "{d:#?}");
    let src = site_with("").replace("http-errors pages\n", "http-errors pages\n    errorfiles other\n");
    assert!(has_error(&fail(&src), 2, "errorfiles"));
}

#[test]
fn site_errorfile_is_kept_next_to_the_imported_section() {
    let (cfg, _) = ok(&site_with("    errorfiles pages\n    errorfile 404 /local.http\n"));
    let s = site(&cfg, "a.example.com");
    assert_eq!(s.errorfiles.as_deref(), Some("pages"));
    assert_eq!(s.errors[0], ErrorEntry { code: 404, action: ErrorAction::File(PathBuf::from("/local.http")) });
}
