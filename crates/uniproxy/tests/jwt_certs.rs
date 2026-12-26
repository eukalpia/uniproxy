//! The certificates that tokens are checked with: `tls.jwt_certs`, `jwt on` in a crt-list, and `show|add|del ssl jwt`
//! while the proxy runs.

use std::io::{Read, Write};
use std::path::PathBuf;

use crate::support::{api, connect, free_port, start, tls, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// What the site says to a token that is signed with RS256, when the request names the certificate `key`.
fn ask(port: u16, path: &str, key: &str) -> String {
    let all = include_str!("../../uniproxy-acl/tests/fixtures/jwt/tokens.txt");
    let token = all.lines().find_map(|l| l.strip_prefix("RS256 ")).unwrap();
    let mut s = connect(port);
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nX-Token: {token}\r\nX-Key: {key}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    answer.split(' ').nth(1).unwrap_or_else(|| panic!("{answer:?}")).to_owned()
}

#[test]
fn a_token_is_good_only_with_a_certificate_that_is_for_tokens_now() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("jwt-certs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |n: &str| dir.join(n).display().to_string();
    std::fs::write(path("rsa.pem"), include_str!("../../uniproxy-acl/tests/fixtures/jwt/rsa-cert.pem")).unwrap();
    for name in ["served", "listed", "plain"] {
        std::fs::write(path(&format!("{name}.pem")), tls::leaf(&[&format!("{name}.test")]).both()).unwrap();
    }
    std::fs::write(path("list.txt"), format!("{} [jwt on]\n{}\n", path("listed.pem"), path("plain.pem"))).unwrap();
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         api: {{ token: {TOKEN} }}\n\
         tls: {{ crt_lists: [{:?}], jwt_certs: {{ \"@web/api\": {:?} }} }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:9\"]\n    tls: off\n    http_request:\n\
         \x20     - 'set-var(txn.key) req.hdr(x-key)'\n\
         \x20     - 'return status 200 if {{ path /named }} {{ req.hdr(x-token),jwt_verify_cert(RS256,txn.key) 1 }}'\n\
         \x20     - 'return status 200 if {{ path /own }} {{ req.hdr(x-token),jwt_verify_cert(RS256,\"@web/api\") 1 }}'\n\
         \x20     - 'deny deny_status 403'\n\
         \x20 served.test:\n    to: [\"127.0.0.1:9\"]\n    tls: {{ cert: {:?}, key: {:?} }}\n",
        dir.join("list.txt"),
        dir.join("rsa.pem"),
        dir.join("served.pem"),
        dir.join("served.pem"),
    );
    let _running = start(&write_config("jwt-certs", &text));
    let of = |name: &str| (ask(http, "/named", name), ask(http, "/own", ""));
    let is = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    assert_eq!(of("@web/api"), is("200", "200"));
    // No name opens a file, and a certificate that is only served is not for tokens.
    for name in ["", "nobody", &path("rsa.pem"), &path("listed.pem"), &path("served.pem"), "../rsa.pem"] {
        assert_eq!(ask(http, "/named", name), "403", "{name}");
    }

    let shown = |names: &[&str]| std::iter::once("# filename").chain(names.iter().copied()).map(|n| format!("{n}\n")).collect::<String>();
    let (listed, served) = (path("listed.pem"), path("served.pem"));
    assert_eq!(api(admin, TOKEN, "show ssl jwt"), shown(&[&listed, "@web/api"]));
    api(admin, TOKEN, "del ssl jwt @web/api");
    assert_eq!((of("@web/api"), api(admin, TOKEN, "show ssl jwt")), (is("403", "403"), shown(&[&listed])));
    api(admin, TOKEN, "add ssl jwt @web/api");
    assert_eq!(of("@web/api"), is("200", "200"));

    // What the process serves may become one, and cannot be deleted while it is.
    api(admin, TOKEN, &format!("add ssl jwt {served}"));
    assert_eq!(api(admin, TOKEN, "show ssl jwt"), shown(&[&listed, &served, "@web/api"]));
    assert!(api(admin, TOKEN, &format!("del ssl cert {served}")).contains("in use for JWT validation"));
    // What the process has not loaded cannot, wherever it is on the disk.
    std::fs::write(path("disk.pem"), tls::leaf(&["disk.test"]).both()).unwrap();
    assert!(api(admin, TOKEN, &format!("add ssl jwt {}", path("disk.pem"))).contains("doesn't exist"));
    assert!(api(admin, TOKEN, "del ssl jwt nobody").contains("doesn't exist"));
    // Changing needs the admin level.
    assert_eq!(api(admin, "wrong-token", "del ssl jwt @web/api"), "Permission denied\n");
    assert_eq!(of("@web/api"), is("200", "200"));
    std::fs::remove_dir_all(&dir).ok();
}
