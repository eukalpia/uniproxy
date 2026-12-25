//! `ca-verify-file` and `@system-ca` of a bind line: the first completes the chains and is not
//! named to the client; the second is the system's CA certificates (accepted, with a warning).

use crate::common::*;

fn bind_with(extra: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8443 ssl crt /etc/a.pem verify required {extra}\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn ca_verify_file_is_kept_next_to_ca_file() {
    let (cfg, _) = ok(&bind_with("ca-file /etc/ca.pem ca-verify-file /etc/root.pem"));
    let auth = site(&cfg, "a.example.com").client_auth.clone().expect("client_auth");
    assert_eq!(auth.ca, std::path::PathBuf::from("/etc/ca.pem"));
    assert_eq!(auth.ca_verify, Some(std::path::PathBuf::from("/etc/root.pem")));
}

#[test]
fn ca_verify_file_without_ca_file_is_an_error_with_its_line() {
    let d = fail(&bind_with("ca-verify-file /etc/root.pem"));
    assert!(has_error(&d, 2, "ca-file"), "{d:#?}");
}

#[test]
fn system_ca_is_accepted_with_a_warning() {
    let (cfg, d) = ok(&bind_with("ca-file @system-ca"));
    assert!(d.iter().any(|x| x.line == 2 && x.message.contains("@system-ca")), "{d:#?}");
    let auth = site(&cfg, "a.example.com").client_auth.clone().expect("client_auth");
    assert_eq!(auth.ca, std::path::PathBuf::from("@system-ca"));
}
