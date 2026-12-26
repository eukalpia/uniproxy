//! Userlists: `http-request auth` with `http_auth(...)` / `http_auth_group(...)`.

use crate::support;

use base64::Engine as _;
use support::h2c::Client as H2Client;
use support::*;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

/// sha-crypt test vector: password "foobar".
const HASH: &str = "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/";
/// sha-crypt 100k rounds vector: password "foobar" (slow enough in tests for concurrent overlap).
const SLOW_HASH: &str = "$6$rounds=100000$exn6tVc2j/MZD8uG$BI1Xh8qQSK9J4m14uwy7abn.ctj/TIAzlaVCto0MQrOFIeTXsc1iwzH16XEWo/a7c7Y9eVJvufVzYAs4EsPOy0";

fn cfg(b: std::net::SocketAddr) -> String {
    format!(
        "userlists:\n  staff:\n    alice: {{ password: \"{HASH}\", groups: [admins] }}\n    bob: {{ insecure_password: pw }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    http_request:\n      - \"auth realm Staff if {{ path_beg /private }} !{{ http_auth(staff) }}\"\n      - \"deny if {{ path_beg /admin }} !{{ http_auth_group(staff) admins }}\"\n      - \"set-header X-User %[http_auth_user]\"\n"
    )
}

fn get(p: std::net::SocketAddr, path: &str, creds: Option<&str>) -> Resp {
    let a = creds.map(|c| format!("Authorization: Basic {c}\r\n")).unwrap_or_default();
    one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{a}\r\n").as_bytes()).unwrap()
}

#[test]
fn auth_rules_check_passwords_off_thread_and_groups() {
    rt::block_on(async {
        let b = backend(|_| ok("in"));
        let p = proxy(&cfg(b.addr), HttpOptions::default());
        let (none, wrong, alice, alice_again, bob, bob_admin, alice_admin, public) = client(move || {
            (
                get(p, "/private", None),
                get(p, "/private", Some("YWxpY2U6d3Jvbmc=")),  // alice:wrong
                get(p, "/private", Some("YWxpY2U6Zm9vYmFy")),  // alice:foobar
                get(p, "/private", Some("YWxpY2U6Zm9vYmFy")),
                get(p, "/private", Some("Ym9iOnB3")),          // bob:pw
                get(p, "/admin", Some("Ym9iOnB3")),
                get(p, "/admin", Some("YWxpY2U6Zm9vYmFy")),
                get(p, "/", None),
            )
        })
        .await;
        assert_eq!(none.status, 401);
        assert_eq!(none.header("www-authenticate").as_deref(), Some("Basic realm=\"Staff\""));
        assert_eq!(wrong.status, 401);
        assert_eq!(alice.status, 200);
        assert_eq!(alice_again.status, 200, "second time from the success cache");
        assert_eq!(bob.status, 200);
        assert_eq!(bob_admin.status, 403, "bob is not in admins");
        assert_eq!(alice_admin.status, 200);
        assert_eq!(public.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 5);
        assert_eq!(seen[0].header("x-user").as_deref(), Some("alice"));
    });
}

/// The password is checked off the event loop, and the rules wait for the answer. No rule may act
/// on "not logged in" meanwhile, and none may count twice.
#[test]
fn rules_do_not_act_before_the_password_is_checked() {
    rt::block_on(async {
        let b = backend(|_| ok("in"));
        let yaml = format!(
            "userlists:\n  staff:\n    alice: \"{HASH}\"\nstick_tables:\n  fails: {{ type: ip, size: 100, store: [gpc(2)] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"track-sc0 src table fails\"\n      - \"sc-inc-gpc(0,0)\"\n      - \"sc-inc-gpc(1,0) if !{{ http_auth(staff) }}\"\n      - \"set-header X-All %[sc_get_gpc(0,0)]\"\n      - \"set-header X-Fails %[sc_get_gpc(1,0)]\"\n      - \"set-header X-Late %[http_auth(staff)]\"\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            assert_eq!(get(p, "/", Some("YWxpY2U6Zm9vYmFy")).status, 200); // alice:foobar
            assert_eq!(get(p, "/", Some("YWxpY2U6d3Jvbmc=")).status, 200); // alice:wrong
        })
        .await;
        let seen = b.seen.borrow();
        let counts = |i: usize| (seen[i].header("x-all").unwrap(), seen[i].header("x-fails").unwrap());
        assert_eq!(counts(0), ("1".into(), "0".into()), "the right password is no failure, and the request counts once");
        assert_eq!(counts(1), ("2".into(), "1".into()));
    });
}

#[test]
fn unknown_userlist_and_bad_hashes_are_config_errors() {
    let build = |yaml: &str| {
        let c = uniproxy_config::from_yaml(yaml, "t.yaml").unwrap();
        HttpService::build(&c, HttpOptions::default(), |a| match a {
            uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
            o => Err(format!("{o:?}")),
        })
        .err()
    };
    let e = build("userlists:\n  staff:\n    bob: { insecure_password: pw }\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    http_request:\n      - \"auth if !{ http_auth(stafff) }\"\n").expect("typo accepted");
    assert!(e.contains("t.yaml:8") && e.contains("stafff"), "{e}");
    let e = build("userlists:\n  staff:\n    bob: \"$1$saltsalt$Tr28OVxBsMASC43Zk2Dh9/\"\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n").expect("md5-crypt accepted");
    assert!(e.contains("t.yaml:3"), "{e}");
}

#[test]
fn forty_concurrent_requests_with_one_uncached_password_all_pass_200() {
    rt::block_on(async {
        let b = backend(|_| ok("in"));
        let yaml = format!(
            "userlists:\n  staff:\n    alice: {{ password: \"{SLOW_HASH}\" }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"auth realm Staff if !{{ http_auth(staff) }}\"\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let statuses: Vec<u16> = client(move || {
            let mut h2 = H2Client::connect(p);
            let ids: Vec<u32> = (0..40)
                .map(|_| h2.send("GET", "a.test", "/private", &[("authorization", "Basic YWxpY2U6Zm9vYmFy")], None))
                .collect();
            ids.into_iter().map(|id| h2.read(id).status).collect()
        })
        .await;
        assert_eq!(statuses.len(), 40);
        assert!(statuses.iter().all(|&s| s == 200), "expected 40x 200, got: {statuses:?}");
    });
}

#[test]
fn flood_from_one_address_returns_503_over_bound_while_another_address_logs_in() {
    rt::block_on(async {
        let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("auth_503");
        std::fs::create_dir_all(&dir).unwrap();
        let err503 = dir.join("503.http");
        std::fs::write(&err503, b"HTTP/1.1 503 Service Unavailable\r\nContent-length: 10\r\nContent-Type: text/plain\r\n\r\nauth busy\n").unwrap();

        let b = backend(|_| ok("in"));
        let yaml = format!(
            "trusted_proxies: [127.0.0.0/8]\nuserlists:\n  staff:\n    alice: {{ password: \"{SLOW_HASH}\" }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    errors:\n      503: {}\n    http_request:\n      - \"auth realm Staff if !{{ http_auth(staff) }}\"\n    http_after_response:\n      - \"set-header X-After yes\"\n",
            b.addr,
            err503.display()
        );
        let p = proxy(&yaml, HttpOptions::default());
        let (good, overloaded_count, saw_site_503) = client(move || {
            let mut flooders: Vec<(H2Client, Vec<u32>)> = Vec::new();
            for conn_idx in 0..7 {
                let mut h2 = H2Client::connect(p);
                let mut ids = Vec::with_capacity(100);
                for j in 0..100 {
                    let n = conn_idx * 100 + j;
                    let raw = format!("alice:wrong-{n}");
                    let auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw));
                    let id = h2.send("GET", "a.test", "/private", &[("x-forwarded-for", "198.51.100.1"), ("authorization", &auth)], None);
                    ids.push(id);
                }
                flooders.push((h2, ids));
            }
            // A legitimate client from another address must pass promptly in round-robin order.
            let good = one(
                p,
                b"GET /private HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 198.51.100.2\r\nAuthorization: Basic YWxpY2U6Zm9vYmFy\r\n\r\n",
            )
            .unwrap();
            // The last 10 streams (690..700) are well past the 512 per-address bound and receive
            // 503 immediately with the site's 503 page and after-response header.
            let (last_h2, last_ids) = flooders.last_mut().unwrap();
            let mut overloaded = 0usize;
            let mut site_503 = false;
            for &id in &last_ids[90..] {
                let r = last_h2.read(id);
                if r.status == 503 {
                    overloaded += 1;
                    if r.body == b"auth busy\n" && r.header("x-after") == Some("yes") {
                        site_503 = true;
                    }
                }
            }
            // Drop flooder sockets so workers skip remaining cancelled jobs without hashing them.
            drop(flooders);
            (good, overloaded, site_503)
        })
        .await;
        assert_eq!(good.status, 200, "good client from another IP must not be starved: {}", good.head);
        assert!(overloaded_count > 0, "requests over the per-address auth bound must get 503, got 0");
        assert!(saw_site_503, "503 must use the site's 503 error page and http-after-response");
    });
}

/// `options.proxy_headers`: a client that speaks to a proxy is asked as by one. A request with a plain
/// path, and a site without the option, know only the usual headers.
#[test]
fn a_client_of_a_proxy_shows_its_password_in_the_headers_of_proxies() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.header("x-user").unwrap_or_default()));
        let plain = proxy(&cfg(b.addr), HttpOptions::default());
        let p = proxy(&cfg(b.addr).replace("    http_request:", "    options: { proxy_headers: true }\n    http_request:"), HttpOptions::default());
        client(move || {
            let ask = |p, target: &str, headers: &str| one(p, format!("GET {target} HTTP/1.1\r\nHost: a.test\r\n{headers}\r\n").as_bytes()).unwrap();
            let (whole, bob) = ("http://a.test/private", "Basic Ym9iOnB3");
            let refused = ask(p, whole, "");
            assert_eq!((refused.status, refused.header("proxy-authenticate").as_deref()), (407, Some("Basic realm=\"Staff\"")));
            assert_eq!(refused.header("www-authenticate"), None);
            let taken = ask(p, whole, &format!("Proxy-Authorization: {bob}\r\n"));
            assert_eq!((taken.status, taken.body.as_slice()), (200, &b"bob"[..]));
            assert_eq!(ask(p, whole, &format!("Authorization: {bob}\r\n")).status, 407, "that one is for the server");
            assert_eq!(ask(p, "/private", &format!("Proxy-Authorization: {bob}\r\n")).status, 401);
            assert_eq!(ask(p, "/private", &format!("Authorization: {bob}\r\n")).status, 200);
            assert_eq!(ask(plain, whole, &format!("Proxy-Authorization: {bob}\r\n")).status, 401);

            // Nor does anybody else heed `Proxy-Connection`.
            let ends = |p, target| ask(p, target, "Proxy-Connection: close\r\n").header("connection").as_deref() == Some("close");
            assert_eq!((ends(p, "http://a.test/"), ends(p, "/"), ends(plain, "http://a.test/")), (true, false, false));
        })
        .await;
    });
}

/// Whether a client speaks to a proxy is seen in what it has sent. A rule that writes another address changes nothing of
/// that: one and the same login is checked, named and shown, up to the last rule on the answer.
#[test]
fn a_login_for_a_proxy_stays_one_whatever_becomes_of_the_address() {
    rt::block_on(async {
        let b = backend(|s| ok(&format!("{} {}", s.header("x-user").unwrap_or_default(), s.header("x-token").unwrap_or_default())));
        let yaml = format!(
            "userlists:\n  staff:\n    bob: {{ insecure_password: pw }}\nsites:\n  a.test:\n    options: {{ proxy_headers: true }}\n    routes:\n      - {{ if: \"{{ http_auth_user -m str bob }}\", to: [\"{}\"] }}\n    http_request:\n      - \"auth unless {{ http_auth(staff) }}\"\n      - \"set-uri /inside\"\n      - \"set-header X-User %[http_auth_user]\"\n    http_response:\n      - \"set-header x-then %[http_auth_user]\"\n    http_after_response:\n      - \"set-header x-last %[http_auth_user]\"\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        // (eve:pw, for the server.)
        let r = client(move || one(p, b"GET http://a.test/private HTTP/1.1\r\nHost: a.test\r\nProxy-Authorization: Basic Ym9iOnB3\r\nAuthorization: Basic ZXZlOnB3\r\n\r\n").unwrap()).await;
        assert_eq!((r.status, String::from_utf8_lossy(&r.body).trim()), (200, "bob"));
        assert_eq!((r.header("x-then").as_deref(), r.header("x-last").as_deref()), (Some("bob"), Some("bob")));
        assert!(b.seen.borrow()[0].head.starts_with("GET /inside "));
    });
}

/// Two fields of a kind that there is only one of: nobody could say which one counts.
#[test]
fn there_is_one_login_of_each_kind() {
    rt::block_on(async {
        let b = backend(|_| ok("in"));
        let p = proxy(&format!("sites:\n  a.test:\n    options: {{ proxy_headers: true }}\n    to: [\"{}\"]\n", b.addr), HttpOptions::default());
        client(move || {
            let ask = |fields: &str| one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").as_bytes()).unwrap();
            let (a, pa) = ("Authorization: Bearer 1\r\n", "Proxy-Authorization: Bearer 2\r\n");
            assert_eq!([a.repeat(2), pa.repeat(2), format!("{a}{pa}{pa}")].map(|fields| ask(&fields).status), [400; 3]);
            assert_eq!([a.to_owned(), pa.to_owned(), format!("{a}{pa}")].map(|fields| ask(&fields).status), [200; 3]);
            // Each word that ends the connection is heard, whichever field it is in.
            for (fields, ends) in [("keep-alive\r\nProxy-Connection: close", true), ("close\r\nProxy-Connection: keep-alive", true), ("keep-alive\r\nProxy-Connection: keep-alive", false)] {
                let r = one(p, format!("GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nProxy-Connection: {fields}\r\n\r\n").as_bytes()).unwrap();
                assert_eq!(r.header("connection").as_deref() == Some("close"), ends, "{fields}");
            }
        })
        .await;
    });
}

/// A password is what is written, whatever characters are in it.
#[test]
fn a_password_in_the_clear_is_taken_as_it_is() {
    rt::block_on(async {
        let b = backend(|_| ok("in"));
        for password in ["a\"b\"c", "it's", "'quoted'", "\"quoted\"", "back\\slash", "back\\", "sh#arp", "#", "two words", "tab\there", "groups", "%C3 é"] {
            let yaml = format!(
                "userlists:\n  staff:\n    bob: {{ insecure_password: {}, groups: [admins] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"auth if !{{ http_auth_group(staff) admins }}\"\n",
                serde_like(password), b.addr
            );
            let p = proxy(&yaml, HttpOptions::default());
            let ask = move |password: String| {
                client(move || {
                    let shown = base64::engine::general_purpose::STANDARD.encode(format!("bob:{password}"));
                    one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic {shown}\r\n\r\n").as_bytes()).unwrap().status
                })
            };
            assert_eq!(ask(password.to_owned()).await, 200, "{password}");
            assert_eq!(ask(password.replace(['"', '\''], "") + "x").await, 401, "{password}");
        }
    });
}

/// As a string of YAML in double quotes.
fn serde_like(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"").replace('\t', "\\t"))
}
