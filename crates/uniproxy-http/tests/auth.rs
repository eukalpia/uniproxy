//! Userlists: `http-request auth` with `http_auth(...)` / `http_auth_group(...)`.

use crate::support;

use support::*;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

/// sha-crypt test vector: password "foobar".
const HASH: &str = "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/";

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
