//! Maps and lists that change while the proxy runs: by rules (`add-acl`, `set-map`, …) and by
//! the runtime API (management.txt 9.3).

use crate::support;

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use support::*;
use uniproxy_config::model::Address;
use uniproxy_http::{HttpOptions, HttpService, Worker};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Starts a proxy with these rules, and its admin endpoint; `files` are there for `-f` and `map`. Runs `f` with the two ports.
fn with_rules<T: Send + 'static>(
    files: &[(&str, &[u8])],
    rules: &str,
    f: impl FnOnce(SocketAddr, SocketAddr) -> T + Send + 'static,
) -> T {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("lists-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    let opts = HttpOptions { config_dir: Some(dir.clone()), ..HttpOptions::default() };
    let rules = rules.to_string();
    let out = rt::block_on(async move {
        let b = backend(|s| ok(&s.header("x-map").unwrap_or_default()));
        let yaml = format!("api: {{ token: \"{TOKEN}\" }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n{rules}", b.addr);
        let cfg = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
        let svc = HttpService::build(&cfg, opts, |x| match x {
            Address::Ip(sa) => Ok(*sa),
            o => Err(format!("{o:?}")),
        });
        let svc = Arc::new(svc.unwrap_or_else(|e| panic!("{e}")));
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (front, admin) = (l.local_addr().unwrap(), admin_of(&svc, Some(TOKEN)));
        rt::spawn(uniproxy_http::serve_http(LocalAccept::Own(l), Rc::new(Worker::new(svc, 0, None))));
        client(move || f(front, admin)).await
    });
    let _ = std::fs::remove_dir_all(dir);
    out
}

fn get(p: SocketAddr, path: &str, headers: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{headers}\r\n").as_bytes()).unwrap()
}

fn api(admin: SocketAddr, cmd: &str) -> String {
    let req = format!(
        "POST /api HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\n\r\n{cmd}",
        cmd.len()
    );
    String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
}

/// The usual trap: who asks for `/.env` is refused from then on, until somebody takes the
/// address off the list.
#[test]
fn a_rule_puts_a_client_on_the_list_that_another_rule_reads() {
    let rules = r#"    http_request:
      - "deny status 429 if { req.hdr(x-client) -m ip -f virt@bad }"
      - "add-acl(virt@bad) %[req.hdr(x-client)] if { path /.env }"
      - "del-acl(virt@bad) %[req.hdr(x-client)] if { path /pardon }"
"#;
    with_rules(&[], rules, |p, admin| {
        let from = |path, ip: &str| get(p, path, &format!("X-Client: {ip}\r\n")).status;
        assert_eq!((from("/", "10.0.0.1"), from("/.env", "10.0.0.1")), (200, 200));
        assert_eq!((from("/", "10.0.0.1"), from("/", "10.0.0.2")), (429, 200));
        // Not an address, and no header at all: neither gets on the list.
        assert_eq!((from("/.env", "nonsense"), get(p, "/.env", "").status), (200, 200));
        assert_eq!(api(admin, "show acl virt@bad").lines().count(), 1);
        // The same client again is not a second entry.
        assert_eq!(api(admin, "del acl virt@bad 10.0.0.1").trim(), "");
        assert_eq!(from("/", "10.0.0.1"), 200);
        assert_eq!(api(admin, "add acl virt@bad 10.0.0.0/24").trim(), "");
        assert_eq!((from("/", "10.0.0.2"), from("/", "10.0.1.2")), (429, 200));
        assert!(api(admin, "add acl virt@bad nonsense").contains("nonsense"));
    });
}

#[test]
fn a_map_is_changed_by_responses_and_by_the_api() {
    let rules = r#"    http_request:
      - "set-header X-Map %[path,map_beg(paths.map,none)]"
      - "del-map(paths.map) /gone if { path /gone }"
    http_response:
      - "set-map(paths.map) /set/%[res.cook(id)] made-by-a-response if { res.cook(id) -m found }"
      - "set-map(paths.map) /seen %[status]"
"#;
    let file = "# path  value\n/a first\n/a/b second one\n/gone here\n";
    with_rules(&[("paths.map", file.as_bytes())], rules, |p, admin| {
        let value = |path| String::from_utf8(get(p, path, "").body).unwrap();
        assert_eq!((value("/a/x"), value("/a/b/c"), value("/c")), ("first".into(), "second one".into(), "none".into()));
        assert_eq!(value("/seen"), "200");
        // The value was there when the rule in front read it.
        assert_eq!((value("/gone"), value("/gone")), ("here".into(), "none".into()));

        let shown = api(admin, "show map");
        assert!(shown.contains("0 (paths.map) a file used by map. curr_ver=0 next_ver=0 entry_cnt=3"), "{shown}");
        assert_eq!(api(admin, "set map paths.map /a changed").trim(), "");
        assert_eq!(value("/a/x"), "changed");
        assert!(api(admin, "get map #0 /a/bcd").contains("type=beg, case=sensitive, found=yes, idx=tree, key=\"/a/b\", value=\"second one\""));

        // Everything at once.
        assert_eq!(api(admin, "prepare map paths.map").trim(), "New version created: 1");
        assert_eq!(api(admin, "add map @1 paths.map /a new").trim(), "");
        assert_eq!(value("/a/b"), "second one");
        assert_eq!(api(admin, "commit map @1 paths.map").trim(), "");
        let shown = api(admin, "show map paths.map");
        assert!(shown.ends_with(" /a new\n") && shown.lines().count() == 1, "{shown}");
        assert_eq!(value("/a/b"), "new");
    });
}

/// A MaxMind database with one network, 0.0.0.0/1.
#[test]
fn a_database_says_where_a_client_is_from() {
    let mut file = vec![0, 0, 17, 0, 0, 1];
    file.extend([0; 16]);
    file.extend(b"\xe1\x47country\xe1\x48iso_code\x42FR");
    file.extend(b"\xab\xcd\xefMaxMind.com\xe4\x5bbinary_format_major_version\xa1\x02\x4aip_version\xa1\x04\x4anode_count\xa1\x01\x4brecord_size\xa1\x18");
    let rules = r#"    http_request:
      - "deny status 403 if { path /closed } { src,mmdb(geo.mmdb,country.iso_code) -m str FR }"
      - "deny status 429 if { path /open } { src,mmdb(geo.mmdb,country.iso_code) -m str DE }"
      - "set-header X-Map %[src,mmdb(geo.mmdb,country.iso_code)]/%[req.hdr(x-client),mmdb(geo.mmdb,country.iso_code,none)]"
"#;
    with_rules(&[("geo.mmdb", &file)], rules, |p, _| {
        assert_eq!((get(p, "/closed", "").status, get(p, "/open", "").status), (403, 200));
        // (What is no address is not asked about at all, and has no default.)
        for (ip, body) in [("9.9.9.9", "FR/FR"), ("192.0.2.1", "FR/none"), ("2001:db8::1", "FR/none"), ("nobody", "FR/")] {
            let r = get(p, "/", &format!("X-Client: {ip}\r\n"));
            assert_eq!(String::from_utf8(r.body).unwrap(), body, "{ip}");
        }
    });
}
