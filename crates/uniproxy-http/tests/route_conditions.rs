//! `if` and `unless` of a route: any condition of HAProxy chooses the servers (`use_backend ... if`).

use crate::support;

use std::io::Write;
use std::net::SocketAddr;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// `routes`: name, condition line, for each a server that answers with the name. The last one has none.
fn site_with(acls: &str, rules: &str, routes: &[(&'static str, &str)]) -> (SocketAddr, Vec<Backend>) {
    let mut yaml = format!("userlists:\n  staff:\n    ann: {{ insecure_password: pw }}\nsites:\n  a.test:\n{acls}{rules}    routes:\n");
    let mut servers = Vec::new();
    for &(name, cond) in routes {
        let b = backend(move |_| ok(name));
        yaml.push_str(&format!("      - to: [\"{}\"]\n        health: off\n{cond}", b.addr));
        servers.push(b);
    }
    (proxy(&yaml, HttpOptions::default()), servers)
}

fn who(p: SocketAddr, head: &str) -> (u16, String) {
    let r = one(p, format!("GET {head}\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
    (r.status, String::from_utf8_lossy(&r.body).into_owned())
}

fn served(name: &str) -> (u16, String) {
    (200, name.to_owned())
}

#[test]
fn the_first_route_whose_condition_holds_takes_the_request() {
    rt::block_on(async {
        let (p, _servers) = site_with(
            "    acls: { far: \"src 10.0.0.0/8\", beta: \"req.hdr(x-beta) -m found\" }\n",
            "",
            &[
                ("far", "        if: \"far\"\n"),
                ("beta", "        path: /app/*\n        if: \"beta !{ url_param(old) 1 }\"\n"),
                ("near", "        unless: \"beta || { path /plain }\"\n"),
                ("rest", ""),
            ],
        );
        let answers = client(move || {
            [
                who(p, "/app/x HTTP/1.1\r\nX-Beta: 1"),
                who(p, "/app/x?old=1 HTTP/1.1\r\nX-Beta: 1"),
                who(p, "/other HTTP/1.1\r\nX-Beta: 1"),
                who(p, "/app/x HTTP/1.1"),
                who(p, "/plain HTTP/1.1"),
            ]
        })
        .await;
        assert_eq!(answers, ["beta", "rest", "rest", "near", "rest"].map(served));
    });
}

#[test]
fn a_condition_reads_what_the_rules_of_the_site_have_set() {
    rt::block_on(async {
        let (p, _servers) = site_with(
            "",
            "    http_request:\n      - \"set-var(txn.kind) str(api) if { path_beg /v1 }\"\n      - \"set-header X-Kind files if { path_beg /static }\"\n      - \"set-path /moved if { path /old }\"\n",
            &[
                ("api", "        if: \"{ var(txn.kind) -m str api }\"\n"),
                ("files", "        if: \"{ req.hdr(x-kind) files }\"\n"),
                ("moved", "        if: \"{ path /moved }\"\n"),
                ("rest", ""),
            ],
        );
        let answers = client(move || ["/v1/x", "/static/x", "/old", "/x"].map(|path| who(p, &format!("{path} HTTP/1.1")))).await;
        assert_eq!(answers, ["api", "files", "moved", "rest"].map(served));
    });
}

#[test]
fn without_a_route_that_holds_there_is_nothing_here() {
    rt::block_on(async {
        let (p, servers) = site_with("", "", &[("only", "        if: \"{ req.hdr(x-key) secret }\"\n")]);
        let answers = client(move || [who(p, "/ HTTP/1.1").0, who(p, "/ HTTP/1.1\r\nX-Key: secret").0]).await;
        assert_eq!((answers, servers[0].seen.borrow().len()), ([404, 200], 1));
    });
}

#[test]
fn a_condition_may_ask_for_the_user_and_for_the_body() {
    rt::block_on(async {
        let (p, _servers) = site_with(
            "",
            "",
            &[("staff", "        if: \"{ http_auth(staff) }\"\n"), ("order", "        if: \"{ req.body -m sub order }\"\n"), ("rest", "")],
        );
        let answers = client(move || {
            // ann:pw, and ann:no
            let users = ["YW5uOnB3", "YW5uOm5v"].map(|user| who(p, &format!("/ HTTP/1.1\r\nAuthorization: Basic {user}")));
            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 9\r\n\r\nan ").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
            s.write_all(b"order.").unwrap();
            let r = read_resp(&mut s, &mut Vec::new(), false).unwrap();
            (users, (r.status, String::from_utf8_lossy(&r.body).into_owned()))
        })
        .await;
        assert_eq!(answers, (["staff", "rest"].map(served), served("order")));
    });
}

/// Two sites. The routes of `b.test` are named by those of `a.test`.
fn named(routes: &str) -> (SocketAddr, [Backend; 3]) {
    let [one, two, three] = ["one", "two", "three"].map(|name| backend(move |_| ok(name)));
    let yaml = format!(
        "sites:\n  a.test:\n    http_response: [\"set-header X-Site a\"]\n    http_request: [\"set-var(txn.to) req.hdr(x-to)\"]\n    routes:\n{routes}      - {{ to: [\"{}\"], health: off }}\n  b.test:\n    http_response: [\"set-header X-Site b\"]\n    routes:\n      - {{ name: be_two, by_name: only, to: [\"{}\"], health: off }}\n      - {{ name: be_three, path: /or/here, to: [\"{}\"], health: off }}\n",
        three.addr, two.addr, one.addr
    );
    (proxy(&yaml, HttpOptions::default()), [one, two, three])
}

#[test]
fn a_route_takes_the_servers_of_another_one_by_its_name() {
    rt::block_on(async {
        let (p, _servers) = named("      - { path: /known/*, use_route: be_three }\n");
        let answers = client(move || {
            let r = one(p, b"GET /known/x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            ((r.header("x-site").unwrap(), String::from_utf8(r.body).unwrap()), who(p, "/x HTTP/1.1"))
        })
        .await;
        assert_eq!(answers, (("a".into(), "one".into()), served("three")), "the rules are those of the site that was asked");
    });
}

#[test]
fn a_name_that_a_request_gives_reaches_only_what_may_be_named() {
    rt::block_on(async {
        let (p, _servers) = named("      - { use_route: \"be_%[var(txn.to)]\", unless: \"{ path /last }\" }\n      - { path: /x, redirect: { to: \"https://never.test/\" } }\n");
        let answers = client(move || {
            [
                who(p, "/x HTTP/1.1\r\nX-To: two"),
                // It has no `by_name`.
                who(p, "/x HTTP/1.1\r\nX-To: three"),
                who(p, "/x HTTP/1.1\r\nX-To: nobody"),
                who(p, "/x HTTP/1.1"),
                who(p, "/last HTTP/1.1\r\nX-To: two"),
            ]
        })
        .await;
        assert_eq!(answers, ["two", "three", "three", "three", "three"].map(served), "without such a name it is the last route");
    });
}

#[test]
fn a_name_that_no_route_has_is_an_error_at_its_line() {
    let said = |routes: &str| uniproxy_config::from_yaml(&format!("sites:\n  a.test:\n    routes:\n{routes}"), "t.yaml").unwrap_err().iter().map(|e| format!("{e}\n")).collect::<String>();
    assert!(said("      - use_route: nobody\n").contains("4:20"), "{}", said("      - use_route: nobody\n"));
    assert!(said("      - { name: x, use_route: y }\n      - { name: y, use_route: x }\n").contains("сам берёт"));
    assert!(said("      - { use_route: x, balance: random }\n").contains("balance"));
    assert!(said("      - { by_name: true, to: [\"127.0.0.1:1\"] }\n").contains("by_name"));
}

#[test]
fn a_condition_that_means_nothing_stops_the_start_at_its_line() {
    let yaml = "sites:\n  a.test:\n    routes:\n      - to: [\"127.0.0.1:1\"]\n        if: \"nobody\"\n";
    let config = uniproxy_config::from_yaml(yaml, "t.yaml").unwrap();
    let said = uniproxy_http::HttpService::build(&config, HttpOptions::default(), |_| Ok::<_, String>("127.0.0.1:1".parse::<SocketAddr>().unwrap())).err().unwrap();
    assert!(said.contains("t.yaml:5:13") && said.contains("nobody"), "{said}");
}
