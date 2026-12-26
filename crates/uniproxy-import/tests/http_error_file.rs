//! `http-error status <code> content-type <type> file <file>`: the payload is read when the
//! configuration is imported and kept as text. `default-errorfiles` takes back an earlier page of
//! the same status.

use crate::common::*;
use std::path::PathBuf;
use uniproxy_config::model::*;

fn site_with(front: &str) -> String {
    format!(
        "frontend web\n\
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

fn page_file(name: &str, text: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn http_error_file_is_read_and_kept_as_a_text_page() {
    let path = page_file("http-error-down.html", "<p>down for maintenance</p>");
    let front = format!("    http-error status 503 content-type text/html file {}\n", path.display());
    let c = uniproxy_import::convert(&site_with(&front), "haproxy.cfg", path.parent());
    let yaml = c.yaml.expect("при отсутствии ошибок YAML должен быть");
    let cfg = uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").expect("YAML должен загрузиться");
    let entry = site(&cfg, "a.example.com").errors.iter().find(|e| e.code == 503).expect("страница 503");
    assert_eq!(
        entry.action,
        ErrorAction::Text { content_type: "text/html".into(), body: "<p>down for maintenance</p>".into(), headers: vec![] }
    );
}

#[test]
fn http_error_file_without_content_type_is_an_error_with_its_line() {
    let path = page_file("http-error-no-type.html", "x");
    let front = format!("    http-error status 503 file {}\n", path.display());
    let d = fail(&site_with(&front));
    assert!(has_error(&d, 5, "content-type"), "{d:#?}");
}

#[test]
fn http_error_file_that_does_not_exist_is_an_error_with_its_line() {
    let front = "    http-error status 503 content-type text/plain file /nonexistent/page.txt\n";
    let d = fail(&site_with(front));
    assert!(has_error(&d, 5, "/nonexistent/page.txt"), "{d:#?}");
}

#[test]
fn http_error_string_and_file_together_are_an_error() {
    let path = page_file("http-error-both.txt", "x");
    let front = format!("    http-error status 503 content-type text/plain string a file {}\n", path.display());
    let d = fail(&site_with(&front));
    assert!(has_error(&d, 5, "вместе"), "{d:#?}");
}

#[test]
fn default_errorfiles_takes_back_the_page_of_the_status() {
    let front = "    http-error status 503 content-type text/plain string \"down\"\n\
                 \x20   http-error status 503 default-errorfiles\n\
                 \x20   http-error status 500 content-type text/plain string \"oops\"\n";
    let (cfg, _) = ok(&site_with(front));
    let codes: Vec<u16> = site(&cfg, "a.example.com").errors.iter().map(|e| e.code).collect();
    assert_eq!(codes, vec![500]);
}

/// HAProxy drops `content-length`, `transfer-encoding` and `content-type` from `hdr` of an error
/// reply, with a warning; the page keeps its other headers.
#[test]
fn a_length_or_type_header_of_http_error_is_dropped_with_a_warning() {
    let front = "    http-error status 503 content-type text/plain string \"down\" hdr content-length 4 hdr x-page one\n";
    let (cfg, d) = ok(&site_with(front));
    assert!(d.iter().any(|x| x.line == 5 && x.message.contains("content-length")), "{d:#?}");
    let entry = site(&cfg, "a.example.com").errors.iter().find(|e| e.code == 503).expect("страница 503");
    assert_eq!(
        entry.action,
        ErrorAction::Text { content_type: "text/plain".into(), body: "down".into(), headers: vec![("x-page".into(), "one".into())] }
    );
}
