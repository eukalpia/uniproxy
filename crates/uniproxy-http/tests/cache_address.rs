//! The key of a stored answer has all that the server was told of the address, and which server that was. A change by the
//! address that clients use ends the answers for all of them.

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_http::{HttpOptions, Worker, serve_http};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};

use crate::support::fcgi::{self, app};
use crate::support::origin::{Step, answer, origin};
use crate::support::*;

fn ask(p: SocketAddr, host: &str, path: &str, fields: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{fields}\r\n").as_bytes()).unwrap_or_else(|| panic!("no answer for {host}{path}"))
}

fn text(r: &Resp) -> String {
    String::from_utf8(r.body.clone()).unwrap()
}

fn told(head: &str, name: &str) -> String {
    let of = |line: &str| line.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_owned());
    head.lines().find_map(of).unwrap_or_default()
}

/// A server that writes into its answer where it thinks that it is.
fn links(head: &str, max_age: u32) -> Vec<Step> {
    let body = format!("http://{}/", told(head, "x-forwarded-host"));
    vec![answer("200 OK", &format!("cache-control: max-age={max_age}\r\netag: \"1\"\r\nx-host: {}\r\n", told(head, "host")), body.as_bytes())]
}

const OWN_HOST: &str = "        headers: { set: { Host: origin.internal } }\n";

fn site(host: &str, b: SocketAddr, route: &str, more: &str) -> String {
    format!("sites:\n  \"{host}\":\n    cache: {{ size: 4m }}\n    routes:\n      - to: [\"{b}\"]\n{route}{more}")
}

#[test]
fn a_route_with_its_own_host_still_tells_the_server_that_of_the_client() {
    rt::block_on(async {
        let b = origin(|head, _| links(head, 60));
        let yaml = site("*.a.test", b.addr, OWN_HOST, "trusted_proxies: [127.0.0.1]\n");
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            // (With and without a proxy before us that says what the client has asked for.)
            for (n, (host, fields, address)) in [
                ("one.a.test", "", "one.a.test"),
                ("two.a.test", "", "two.a.test"),
                ("one.a.test:1337", "", "one.a.test:1337"),
                ("one.a.test", "X-Forwarded-Host: shop.test\r\n", "shop.test"),
            ]
            .into_iter()
            .enumerate()
            {
                let r = ask(p, host, "/x", fields);
                assert_eq!((text(&r), r.header("age"), r.header("x-host").as_deref()), (format!("http://{address}/"), None, Some("origin.internal")), "{n}");
                let r = ask(p, host, "/x", fields);
                assert_eq!((text(&r), r.header("age").is_some()), (format!("http://{address}/"), true), "{n}");
            }
            // The case of a name is nothing that tells two of them apart.
            assert!(ask(p, "ONE.a.test", "/x", "").header("age").is_some());
        })
        .await;
        assert_eq!(b.asked(), 4);
    });
}

/// `Forwarded` has the host of the client whatever the other two are.
#[test]
fn an_address_that_the_server_is_told_in_forwarded_counts() {
    rt::block_on(async {
        let b = origin(|head, _| vec![answer("200 OK", "cache-control: max-age=60\r\n", told(head, "forwarded").as_bytes())]);
        let p = proxy(&site("*.a.test", b.addr, OWN_HOST, "    options: { forwarded: [host] }\ntrusted_proxies: [127.0.0.1]\n"), HttpOptions::default());
        client(move || {
            for hit in [false, true] {
                for host in ["one.a.test", "two.a.test"] {
                    let r = ask(p, host, "/x", "X-Forwarded-Host: shop.test\r\n");
                    assert_eq!((text(&r), r.header("age").is_some()), (format!("host=\"{host}\""), hit));
                }
            }
        })
        .await;
    });
}

/// What a rule writes there goes to the server as it is.
#[test]
fn an_address_that_a_rule_has_written_counts() {
    rt::block_on(async {
        for field in ["X-Forwarded-Host", "X-Forwarded-Proto"] {
            let name = field.to_owned();
            let b = origin(move |head, _| vec![answer("200 OK", "cache-control: max-age=60\r\n", told(head, &name).as_bytes())]);
            let p = proxy(&site("a.test", b.addr, "", &format!("    http_request:\n      - \"set-header {field} %[req.hdr(x-tenant)]\"\n")), HttpOptions::default());
            client(move || {
                for hit in [false, true] {
                    for tenant in ["red", "blue"] {
                        let r = ask(p, "a.test", "/x", &format!("x-tenant: {tenant}\r\n"));
                        assert_eq!((text(&r).as_str(), r.header("age").is_some()), (tenant, hit), "{field}");
                    }
                }
                // Without a rule nobody but us says it.
                assert!(ask(p, "a.test", "/x", "x-tenant: red\r\nX-Forwarded-Host: blue\r\n").header("age").is_some());
            })
            .await;
        }
    });
}

/// Whoever changes something at the address that clients use, on whichever route: all of its answers go.
#[test]
fn a_change_by_the_address_of_the_client_reaches_all_answers() {
    rt::block_on(async {
        let b = origin(|head, _| match head.split(' ').next().unwrap() {
            "GET" => links(head, 60),
            // It names the new page as the client would, or as it is told that it is called itself.
            _ => vec![answer("201 Created", &format!("location: http://{}/by-client\r\ncontent-location: http://{}/by-server\r\n", told(head, "x-forwarded-host"), told(head, "host")), b"")],
        });
        // Changes take a route of their own, as the server knows it or as the client does.
        let route = |methods: &str, rest: &str| format!("      - to: [\"{}\"]\n        methods: [{methods}]\n{rest}", b.addr);
        for (reads, writes) in [(OWN_HOST, OWN_HOST), (OWN_HOST, ""), ("", OWN_HOST), ("", "")] {
            let yaml = format!("sites:\n  \"*.a.test\":\n    cache: {{ size: 4m }}\n    routes:\n{}{}", route("GET", reads), route("POST, DELETE", writes));
            let p = proxy(&yaml, HttpOptions::default());
            client(move || {
                let is_hit = |host: &str, path: &str| ask(p, host, path, "").header("age").is_some();
                for path in ["/x", "/by-client", "/by-server", "/other"] {
                    assert!(!is_hit("one.a.test", path) && is_hit("one.a.test", path));
                }
                let r = one(p, b"POST /x HTTP/1.1\r\nHost: one.a.test\r\nContent-Length: 0\r\n\r\n").unwrap();
                assert_eq!(r.status, 201);
                for (path, stays) in [("/x", false), ("/by-client", false), ("/by-server", false), ("/other", true)] {
                    assert_eq!(is_hit("one.a.test", path), stays, "{path}, {reads:?} {writes:?}");
                }
            })
            .await;
        }
    });
}

/// The same if a rule gives the server another name only for changes, or only for the rest.
#[test]
fn a_change_reaches_the_answers_under_a_name_that_a_rule_gives() {
    rt::block_on(async {
        let b = origin(|head, _| links(head, 60));
        for (methods, route) in [("POST", ""), ("GET", OWN_HOST), ("POST", OWN_HOST)] {
            let rule = format!("    acls: {{ it: \"method {methods}\" }}\n    http_request:\n      - \"set-header Host a.internal if it\"\n");
            let p = proxy(&site("a.test", b.addr, route, &rule), HttpOptions::default());
            client(move || {
                assert!(ask(p, "a.test", "/x", "").header("age").is_none() && ask(p, "a.test", "/x", "").header("age").is_some());
                assert_eq!(one(p, b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n").unwrap().status, 200);
                assert!(ask(p, "a.test", "/x", "").header("age").is_none(), "{methods}, {route:?}");
            })
            .await;
        }
    });
}

/// Two servers of one route that are not the same: a rule says which of them it is.
#[test]
fn a_server_that_a_rule_has_chosen_has_answers_of_its_own() {
    rt::block_on(async {
        let server = |name: &'static str| origin(move |_, _| vec![answer("200 OK", "cache-control: max-age=1, stale-while-revalidate=600\r\n", name.as_bytes())]);
        let (main, beta) = (server("main"), server("beta"));
        // Two doors of the proxy, and the second one leads to another server.
        let doors = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap());
        let [first, second] = [0, 1].map(|n: usize| doors[n].local_addr().unwrap());
        let yaml = format!(
            "sites:\n  a.test:\n    cache: {{ size: 4m, stale: {{}} }}\n    balance: first\n    health: off\n    use_server:\n      - \"beta if {{ req.hdr(x-beta) 1 }}\"\n      - \"beta if {{ dst_port {} }}\"\n    to:\n      - {{ addr: \"{}\", name: main }}\n      - {{ addr: \"{}\", name: beta }}\n",
            second.port(), main.addr, beta.addr
        );
        let svc = service(&yaml, HttpOptions::default());
        let worker = Rc::new(Worker::new(svc, 0, None));
        for door in doors {
            rt::spawn(serve_http(LocalAccept::Own(door), worker.clone()));
        }
        let all = move |told: &'static str| {
            client(move || {
                for (p, fields, name) in [(first, "", "main"), (first, "x-beta: 1\r\n", "beta"), (second, "", "beta"), (first, "", "main")] {
                    assert_eq!(text(&ask(p, "a.test", "/x", fields)), name, "{told}: {fields}");
                }
            })
        };
        all("fetched").await;
        rt::sleep(Duration::from_millis(1100)).await;
        // The old ones are given, and each is renewed by the server that it is from.
        all("old").await;
        rt::sleep(Duration::from_millis(300)).await;
        all("renewed behind").await;
        assert!(main.asked() >= 2 && beta.asked() >= 2, "{} {}", main.asked(), beta.asked());
    });
}

/// An application makes links with the port that it is told, which is not always in `Host`.
#[test]
fn a_port_that_the_server_is_told_counts() {
    let app = app(|got| fcgi::answer(&format!("Cache-Control: max-age=60\r\n\r\n{}", got.get("SERVER_PORT"))));
    rt::block_on(async {
        let b = origin(|head, _| vec![answer("200 OK", "cache-control: max-age=60\r\n", told(head, "x-original-to").rsplit(':').next().unwrap().as_bytes())]);
        for (to, more) in [(app.addr, "    fastcgi: { docroot: /srv/www, index: index.php }\n"), (b.addr, "    options: { originalto: true }\n")] {
            let svc = service(&format!("sites:\n  a.test:\n    cache: {{ size: 4m }}\n    to: [\"{to}\"]\n{more}"), HttpOptions::default());
            let worker = Rc::new(Worker::new(svc, 0, None));
            let doors = [(); 2].map(|()| {
                let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
                let at = l.local_addr().unwrap();
                rt::spawn(serve_http(LocalAccept::Own(l), worker.clone()));
                at
            });
            client(move || {
                for hit in [false, true] {
                    for door in doors {
                        let r = ask(door, "a.test", "/x", "");
                        assert_eq!((text(&r), r.header("age").is_some()), (door.port().to_string(), hit), "{more}");
                    }
                }
            })
            .await;
        }
    });
}

/// What many wait for, what is renewed, and what is fetched in pieces: each address has its own.
#[test]
fn fetches_for_all_are_for_all_of_one_address() {
    rt::block_on(async {
        let b = origin(|head, n| {
            if head.contains("range: bytes=") {
                let body = [told(head, "x-forwarded-host").as_bytes(), &[b'.'; 2000]].concat();
                return vec![Step::Wait(100), answer("206 Partial Content", &format!("cache-control: max-age=60\r\netag: \"1\"\r\ncontent-range: bytes 0-{}/{}\r\n", body.len() - 1, body.len()), &body)];
            }
            // (The first two are past soon, and those that renew them are not.)
            let mut steps = links(head, if n < 2 { 1 } else { 60 });
            steps.insert(0, Step::Wait(100));
            steps
        });
        let yaml = site("*.a.test", b.addr, OWN_HOST, "").replace("size: 4m", "size: 16m, max_object: 4m, slice: 1m, coalesce: true, stale: { while_revalidate: 1h }");
        let p = proxy(&yaml, HttpOptions::default());
        let round = move |range: bool| {
            client(move || {
                let all: Vec<_> = (0..40)
                    .map(|i| {
                        std::thread::spawn(move || {
                            let host = format!("{}.a.test", ["one", "two"][i % 2]);
                            let r = ask(p, &host, if range { "/film" } else { "/x" }, if range { "Range: bytes=0-9\r\n" } else { "" });
                            assert_eq!(text(&r), if range { host } else { format!("http://{host}/") });
                        })
                    })
                    .collect();
                all.into_iter().for_each(|one| one.join().unwrap());
            })
        };
        round(false).await;
        assert_eq!(b.asked(), 2);
        rt::sleep(Duration::from_millis(1100)).await;
        round(false).await;
        rt::sleep(Duration::from_millis(300)).await;
        round(false).await;
        assert_eq!(b.asked(), 4, "each was renewed once");
        let mut renewed: Vec<String> = b.seen.borrow()[2..].iter().map(|head| told(head, "x-forwarded-host")).collect();
        renewed.sort();
        assert_eq!(renewed, ["one.a.test", "two.a.test"]);
        round(true).await;
        assert_eq!(b.asked(), 6);
    });
}
