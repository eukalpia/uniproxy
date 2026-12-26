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

/// `http-error status <code> content-type <type> string <text>` is a page the proxy builds; its
/// `hdr` lines are its headers. Log-format bodies and `file` are not converted, and say so.
#[test]
fn http_error_string_becomes_a_text_page_with_its_headers() {
    let (cfg, _) = ok(&site_with("    http-error status 503 content-type text/plain string \"down soon\" hdr x-page one\n"));
    let s = site(&cfg, "a.example.com");
    assert_eq!(
        s.errors[0],
        ErrorEntry {
            code: 503,
            action: ErrorAction::Text { content_type: "text/plain".into(), body: "down soon".into(), headers: vec![("x-page".into(), "one".into())] }
        }
    );
}

#[test]
fn http_error_without_content_type_or_with_a_log_format_header_is_refused() {
    let d = fail(&site_with("    http-error status 503 string \"down\"\n"));
    assert!(d.iter().any(|x| x.message.contains("content-type")), "{d:#?}");
    let d = fail(&site_with("    http-error status 503 content-type text/plain string x hdr x-id %[uuid]\n"));
    assert!(d.iter().any(|x| x.message.contains("формат")), "{d:#?}");
}

/// Of two pages for one status the last one counts, also over one of `defaults`.
#[test]
fn a_later_page_for_the_same_status_takes_the_place_of_the_first() {
    let src = format!("defaults\n    mode http\n    errorfile 503 /old.http\n    errorfile 502 /kept.http\n{}", site_with("    errorfile 503 /new.http\n    http-error status 503 content-type text/plain string gone\n"))
        .replace("    errorloc 404 /missing\n", "    errorloc 404 /missing\n    errorfile 404 /later.http\n");
    let (cfg, _) = ok(&src);
    let errors = &site(&cfg, "a.example.com").errors;
    assert_eq!(errors.iter().map(|e| e.code).collect::<Vec<_>>(), [502, 503]);
    assert!(matches!(&errors[1].action, ErrorAction::Text { body, .. } if body == "gone"), "{errors:?}");
    let section = &cfg.http_errors[0].entries;
    assert_eq!(section.iter().find(|e| e.code == 404).map(|e| e.action.clone()), Some(ErrorAction::File(PathBuf::from("/later.http"))));
}

#[test]
fn a_header_of_a_page_is_there_once() {
    let page = |headers: &str| site_with(&format!("    http-error status 503 content-type text/plain string gone {headers}\n"));
    let d = fail(&page("hdr X-A 1 hdr x-a 2"));
    assert!(has_error(&d, 9, "дважды"), "{d:#?}");
    let (cfg, d) = ok(&page("hdr X-A 1 hdr Connection close"));
    assert!(has_warning(&d, 9, "Connection"), "{d:#?}");
    assert!(matches!(&site(&cfg, "a.example.com").errors[0].action, ErrorAction::Text { headers, .. } if headers.len() == 1));
}

/// Pages of `defaults` are those of the frontend and of its backends: a site has them once.
#[test]
fn pages_of_defaults_are_pages_of_the_site() {
    let src = |front: &str| format!("defaults\n    mode http\n    errorfile 503 /all.http\n    errorfiles pages\n{}", site_with(front));
    let (cfg, d) = ok(&src(""));
    assert_eq!(site(&cfg, "a.example.com").errors.len(), 1);
    assert!(!d.iter().any(|x| x.message.contains("errorfile")), "{d:#?}");
    let (_, d) = ok(&src("    errorfile 503 /own.http\n"));
    assert!(has_warning(&d, 3, "503"), "{d:#?}");
    let d = fail(&site_with("").replace("    server s1", "    errorfile 503 /b.http\n    server s1"));
    assert!(has_error(&d, 12, "в бэкенде"), "{d:#?}");
}
