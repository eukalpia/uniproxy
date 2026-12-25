//! `enable|disable dynamic-cookie backend` and `set dynamic-cookie-key backend`, and the cookies
//! that dynamic cookies give out: the id of a server is HAProxy's hash of the key and its address.

use crate::support;

use std::net::SocketAddr;

use support::*;
use uniproxy_core::lb::hash_of;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// The site `a.test` with a cookie `SRV` on one backend, dynamic with `key` when it is given.
fn yaml(cookie: &str, addr: SocketAddr) -> String {
    format!(
        "api: {{ token: \"{TOKEN}\" }}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   cookie: {{ name: SRV{cookie} }}\n\
         \x20   to:\n\
         \x20     - addr: {addr}\n\
         \x20       name: s1\n"
    )
}

fn api(admin: SocketAddr, cmd: &str, token: Option<&str>) -> String {
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let req = format!("POST /api HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: {}\r\n\r\n{cmd}", cmd.len());
    String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
}

/// The value of `SRV` that the answer to a request without a cookie gives out.
fn given_out(front: SocketAddr) -> Option<String> {
    let resp = one(front, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")?;
    let set = resp.header("set-cookie")?;
    let value = set.strip_prefix("SRV=")?;
    Some(value.split(';').next()?.to_owned())
}

fn hash_hex(key: &str, addr: SocketAddr) -> String {
    format!("{:016x}", hash_of(key.as_bytes(), addr))
}

#[test]
fn the_cookie_names_the_server_by_the_hash_of_the_key_and_follows_the_switch() {
    rt::block_on(async {
        let b = backend(|_| ok("B"));
        let svc = service(&yaml(", dynamic: true, dynamic_cookie_key: secret", b.addr), HttpOptions::default());
        let front = support::front(&svc, None);
        let admin = admin_of(&svc, Some(TOKEN));
        let (given, back_to_it, off, given_off, unknown_key) = client(move || {
            let given = given_out(front);
            // A cookie that the same key gave out names the server, as it would for HAProxy.
            let hash = hash_hex("secret", b.addr);
            let back_to_it = one(front, format!("GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV={hash}\r\n\r\n").as_bytes()).unwrap().body;
            let off = api(admin, "disable dynamic-cookie backend a.test", Some(TOKEN));
            let given_off = given_out(front);
            let unknown_key = api(admin, "enable dynamic-cookie backend nope", Some(TOKEN));
            (given, back_to_it, off, given_off, unknown_key)
        })
        .await;
        assert_eq!(given, Some(hash_hex("secret", b.addr)), "the id is HAProxy's hash of key, address and port");
        assert_eq!(back_to_it, b"B", "a cookie with that hash names the server");
        assert_eq!(off, "");
        assert_ne!(given_off, Some(hash_hex("secret", b.addr)), "off: the id without dynamic cookies");
        assert!(given_off.is_some(), "off: the server still has an id");
        assert_eq!(unknown_key, "No such backend.\n");
    });
}

#[test]
fn enable_again_and_a_new_key_change_the_ids_given_out() {
    rt::block_on(async {
        let b = backend(|_| ok("B"));
        let svc = service(&yaml(", dynamic: true, dynamic_cookie_key: secret", b.addr), HttpOptions::default());
        let front = support::front(&svc, None);
        let admin = admin_of(&svc, Some(TOKEN));
        let (set_key, with_new, disable, enable, back) = client(move || {
            let set_key = api(admin, "set dynamic-cookie-key backend a.test other", Some(TOKEN));
            let with_new = given_out(front);
            let disable = api(admin, "disable dynamic-cookie backend a.test", Some(TOKEN));
            let enable = api(admin, "enable dynamic-cookie backend a.test", Some(TOKEN));
            let back = given_out(front);
            (set_key, with_new, disable, enable, back)
        })
        .await;
        assert_eq!(set_key, "");
        assert_eq!(with_new, Some(hash_hex("other", b.addr)), "a new key gives new ids");
        assert_eq!(disable, "");
        assert_eq!(enable, "");
        assert_eq!(back, Some(hash_hex("other", b.addr)), "enable again computes them with the key that is set");
    });
}

#[test]
fn enabling_needs_a_key_and_a_backend_with_cookies() {
    rt::block_on(async {
        let b = backend(|_| ok("B"));
        let svc = service(&yaml("", b.addr), HttpOptions::default());
        let front = support::front(&svc, None);
        let admin = admin_of(&svc, Some(TOKEN));
        let (enable_without_key, set, enable, given, no_cookie) = client(move || {
            let enable_without_key = api(admin, "enable dynamic-cookie backend a.test", Some(TOKEN));
            let set = api(admin, "set dynamic-cookie-key backend a.test k", Some(TOKEN));
            let enable = api(admin, "enable dynamic-cookie backend a.test", Some(TOKEN));
            let given = given_out(front);
            let no_cookie = api(admin, "set dynamic-cookie-key backend nope k", Some(TOKEN));
            (enable_without_key, set, enable, given, no_cookie)
        })
        .await;
        assert_eq!(enable_without_key, "No dynamic cookie key is set for this backend.\n");
        assert_eq!(set, "");
        assert_eq!(enable, "");
        assert_eq!(given, Some(hash_hex("k", b.addr)));
        assert_eq!(no_cookie, "No such backend.\n");
    });
}

#[test]
fn the_dynamic_cookie_commands_need_admin() {
    rt::block_on(async {
        let b = backend(|_| ok("B"));
        let svc = service(&yaml(", dynamic: true, dynamic_cookie_key: secret", b.addr), HttpOptions::default());
        let admin = admin_of(&svc, Some(TOKEN));
        let (enable, disable, set) = client(move || {
            (
                api(admin, "enable dynamic-cookie backend a.test", None),
                api(admin, "disable dynamic-cookie backend a.test", None),
                api(admin, "set dynamic-cookie-key backend a.test k", None),
            )
        })
        .await;
        assert!(enable.contains("Permission denied"), "{enable}");
        assert!(disable.contains("Permission denied"), "{disable}");
        assert!(set.contains("Permission denied"), "{set}");
    });
}
