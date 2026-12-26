//! `forward_auth`: a service is asked about each request before anything else is done with it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::support::front3::front3;
use crate::support::{Backend, Seen, backend, client, connect, h2c, h3c, ok, one, proxy, read_resp, service};
use uniproxy_config::model::Address;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

/// Lets those with the cookie `ok` in, as `anna`, and sends the others to log in.
fn login() -> Backend {
    backend(|seen: &Seen| {
        if seen.header("cookie").as_deref() == Some("ok") {
            return b"HTTP/1.1 200 OK\r\nremote-user: anna\r\nremote-groups: staff\r\nx-secret: no\r\ncontent-length: 2\r\n\r\nhi".to_vec();
        }
        b"HTTP/1.1 302 Found\r\nlocation: https://login.test/\r\nset-cookie: s=1\r\nset-cookie: t=2\r\nx-hop: 1\r\nconnection: x-hop\r\ncontent-length: 5\r\n\r\nlogin".to_vec()
    })
}

/// A site `a.test` in front of `app`, whose routes are `routes`, and `login.test`, whose route is called `sso`.
fn sites(site: &str, app: SocketAddr, auth: SocketAddr) -> String {
    format!("sites:\n  a.test:\n{}\n  login.test:\n    routes:\n      - {{ name: sso, to: [\"{auth}\"], timeouts: {{ request: 300ms, connect: 300ms, queue: 300ms }}, retries: 0 }}\n", site.replace("APP", &app.to_string()))
}

const ALL: &str = "    forward_auth: { route: sso, uri: \"/check?x=1\", copy_headers: [Remote-User, Remote-Groups, Remote-Email] }\n    to: [\"APP\"]";

fn setup(site: &str) -> (Backend, Backend, SocketAddr) {
    let (app, auth) = (backend(|_| ok("secret")), login());
    let p = proxy(&sites(site, app.addr, auth.addr), HttpOptions::default());
    (app, auth, p)
}

fn get(path: &str, fields: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{fields}\r\n").into_bytes()
}

#[test]
fn a_good_answer_lets_the_request_go_on_with_what_it_says() {
    rt::block_on(async {
        let (app, auth, p) = setup(ALL);
        let resp = client(move || one(p, &get("/a%20b?q=1", "cookie: ok\r\nauthorization: Basic x\r\nrange: bytes=0-1\r\nif-none-match: \"1\"\r\n"))).await.unwrap();
        assert_eq!((resp.status, resp.body.as_slice()), (200, &b"secret"[..]));

        let asked = auth.seen.borrow()[0].clone();
        assert!(asked.head.starts_with("GET /check?x=1 HTTP/1.1\r\nhost: a.test\r\n"), "{}", asked.head);
        for (name, value) in [
            ("cookie", "ok"),
            ("authorization", "Basic x"),
            ("x-forwarded-method", "GET"),
            ("x-forwarded-uri", "/a%20b?q=1"),
            ("x-forwarded-host", "a.test"),
            ("x-forwarded-proto", "http"),
            ("x-forwarded-for", "127.0.0.1"),
            ("x-original-method", "GET"),
            ("x-original-url", "http://a.test/a%20b?q=1"),
        ] {
            assert_eq!(asked.header(name).as_deref(), Some(value), "{name}: {}", asked.head);
        }
        // With these the service would answer for a part, or that nothing has changed.
        assert!(asked.header("range").is_none() && asked.header("if-none-match").is_none());

        let got = app.seen.borrow()[0].clone();
        assert_eq!((got.header("remote-user").as_deref(), got.header("remote-groups").as_deref()), (Some("anna"), Some("staff")));
        assert!(got.header("x-secret").is_none() && got.header("x-forwarded-uri").is_none(), "{}", got.head);
        assert_eq!(got.header("range").as_deref(), Some("bytes=0-1"));
    });
}

#[test]
fn a_client_cannot_say_who_it_is() {
    rt::block_on(async {
        let (app, auth, p) = setup(ALL);
        let spoof = "cookie: ok\r\nremote-user: root\r\nREMOTE_USER: root\r\nremote_groups: admins\r\nremote-email: root@a.test\r\nRemote_Email: root@a.test\r\n\
                     x-forwarded-uri: /public\r\nX_Forwarded_Uri: /public\r\nx-original-url: http://a.test/public\r\nx-forwarded-method: HEAD\r\nconnection: remote-user, x-forwarded-uri\r\n";
        assert_eq!(client(move || one(p, &get("/admin", spoof))).await.unwrap().status, 200);
        let got = app.seen.borrow()[0].head.to_ascii_lowercase();
        assert!(!got.contains("root") && !got.contains("admins"), "{got}");
        // What a `Connection` of the client names is not taken away either.
        assert_eq!(got.matches("anna").count(), 1, "{got}");
        let asked = auth.seen.borrow()[0].head.clone();
        assert!(!asked.contains("public") && !asked.contains("HEAD"), "{asked}");
        assert!(asked.contains("x-forwarded-uri: /admin\r\n"), "{asked}");
    });
}

#[test]
fn any_other_answer_is_for_the_client_and_the_connection_goes_on() {
    rt::block_on(async {
        let (app, _auth, p) = setup(ALL);
        client(move || {
            let (mut s, mut rest) = (connect(p), Vec::new());
            use std::io::Write;
            s.write_all(&get("/", "")).unwrap();
            let no = read_resp(&mut s, &mut rest, false).unwrap();
            assert_eq!((no.status, no.body.as_slice()), (302, &b"login"[..]));
            assert_eq!(no.header("location").as_deref(), Some("https://login.test/"));
            assert_eq!(no.head.matches("set-cookie: ").count(), 2, "{}", no.head);
            assert!(no.header("x-hop").is_none(), "{}", no.head);
            // The body of the request is not taken for the next one.
            s.write_all(b"POST / HTTP/1.1\r\nhost: a.test\r\ncontent-length: 40\r\n\r\nGET /x HTTP/1.1\r\nhost: a.test\r\ncookie:ok").unwrap();
            assert_eq!(read_resp(&mut s, &mut rest, false).unwrap().status, 302);
            s.write_all(b"HEAD / HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap();
            let head = read_resp(&mut s, &mut rest, true).unwrap();
            assert_eq!((head.status, head.header("content-length").as_deref()), (302, Some("5")));
            s.write_all(&get("/", "cookie: ok\r\n")).unwrap();
            assert_eq!(read_resp(&mut s, &mut rest, false).unwrap().body, b"secret");
            assert!(rest.is_empty());
        })
        .await;
        assert_eq!(app.seen.borrow().len(), 1, "only the last one has reached the server");
    });
}

#[test]
fn a_body_goes_on_whole_after_the_question() {
    rt::block_on(async {
        let (app, auth, p) = setup(ALL);
        let body = "x".repeat(100_000);
        let sent = body.clone();
        let resp = client(move || one(p, format!("POST /up HTTP/1.1\r\nhost: a.test\r\ncookie: ok\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{sent}", sent.len()).as_bytes())).await.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(app.seen.borrow()[0].body, body.as_bytes());
        let asked = auth.seen.borrow()[0].clone();
        assert!(asked.head.starts_with("GET ") && asked.body.is_empty() && asked.header("content-length").is_none() && asked.header("content-type").is_none(), "{}", asked.head);
        assert_eq!(asked.header("x-forwarded-method").as_deref(), Some("POST"));
    });
}

#[test]
fn without_an_answer_nothing_goes_on() {
    rt::block_on(async {
        let cut = || b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 100\r\nconnection: close\r\n\r\nshort".to_vec();
        let large = || [b"HTTP/1.1 403 Forbidden\r\ncontent-length: 3000000\r\n\r\n".to_vec(), vec![b'x'; 3_000_000]].concat();
        type Answer = Box<dyn Fn() -> Vec<u8>>;
        let answers: [(&str, u16, Answer); 5] = [
            ("none", 502, Box::new(Vec::new)),
            ("no HTTP", 502, Box::new(|| b"SSH-2.0-x\r\n\r\n".to_vec())),
            ("one that is cut", 502, Box::new(cut)),
            ("one without end", 502, Box::new(large)),
            ("a switch", 502, Box::new(|| b"HTTP/1.1 101 Switching Protocols\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n".to_vec())),
        ];
        for (what, status, answer) in answers {
            let (app, auth) = (backend(|_| ok("secret")), backend(move |_| answer()));
            let p = proxy(&sites(ALL, app.addr, auth.addr), HttpOptions::default());
            assert_eq!(client(move || one(p, &get("/", "cookie: ok\r\n"))).await.unwrap().status, status, "{what}");
            assert!(app.seen.borrow().is_empty(), "{what}");
        }
        // Nobody is there, and one who does not answer in time.
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for (auth, status) in [(gone, 503), (silent.local_addr().unwrap(), 504)] {
            let app = backend(|_| ok("secret"));
            let p = proxy(&sites(ALL, app.addr, auth), HttpOptions::default());
            let began = Instant::now();
            assert_eq!(client(move || one(p, &get("/", "cookie: ok\r\n"))).await.unwrap().status, status);
            assert!(began.elapsed() < Duration::from_secs(3) && app.seen.borrow().is_empty());
        }
    });
}

#[test]
fn a_good_answer_without_an_end_is_good_all_the_same() {
    rt::block_on(async {
        let app = backend(|_| ok("secret"));
        let auth = backend(|_| [b"HTTP/1.1 200 OK\r\nremote-user: anna\r\ncontent-length: 3000000\r\n\r\n".to_vec(), vec![b'x'; 3_000_000]].concat());
        let p = proxy(&sites(ALL, app.addr, auth.addr), HttpOptions::default());
        for _ in 0..2 {
            assert_eq!(client(move || one(p, &get("/", ""))).await.unwrap().status, 200);
        }
        assert_eq!(app.seen.borrow()[1].header("remote-user").as_deref(), Some("anna"));
    });
}

#[test]
fn the_question_comes_before_rules_files_and_the_cache() {
    rt::block_on(async {
        let dir = std::env::temp_dir().join(format!("uniproxy-forward-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "file").unwrap();
        let site = format!(
            "    cache: {{ size: 10m }}\n    forward_auth: {{ route: sso, copy_headers: [remote-groups] }}\n    routes:\n\
             \x20     - {{ path: /files/*, files: {{ root: \"{}\", strip: true }} }}\n\
             \x20     - {{ path: /rule, to: [\"APP\"], http_request: [\"return status 200 content-type text/plain string rule\"] }}\n\
             \x20     - {{ path: /moved, redirect: {{ to: \"https://b.test/\" }} }}\n\
             \x20     - {{ path: /staff, to: [\"APP\"], http_request: [\"deny unless {{ req.hdr(remote-groups) staff }}\"] }}\n\
             \x20     - {{ path: /admins, to: [\"APP\"], http_request: [\"deny unless {{ req.hdr(remote-groups) admins }}\"] }}\n\
             \x20     - {{ path: /open, to: [\"APP\"], forward_auth: off }}\n\
             \x20     - {{ to: [\"APP\"] }}",
            dir.display()
        );
        let app = backend(|_| b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: 6\r\n\r\nsecret".to_vec());
        let auth = login();
        let p = proxy(&sites(&site, app.addr, auth.addr), HttpOptions::default());
        client(move || {
            let status = |path: &str, cookie: &str| one(p, &get(path, cookie)).unwrap().status;
            for path in ["/files/a.txt", "/rule", "/moved", "/staff", "/", "//staff", "/%73taff"] {
                let good = if path == "/moved" { 302 } else { 200 };
                assert_eq!(status(path, "cookie: ok\r\n"), good, "{path}");
                let no = one(p, &get(path, "")).unwrap();
                assert_eq!((no.status, no.header("location").as_deref()), (302, Some("https://login.test/")), "{path}");
            }
            assert_eq!(status("/admins", "cookie: ok\r\nremote-groups: admins\r\n"), 403);
            assert_eq!(status("/open", ""), 200);
        })
        .await;
        std::fs::remove_dir_all(&dir).unwrap();
    });
}

#[test]
fn an_answer_for_one_user_is_not_in_the_cache_for_another() {
    rt::block_on(async {
        let app = backend(|seen| {
            let user = seen.header("remote-user").unwrap_or_default();
            format!("HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: {}\r\n\r\n{user}", user.len()).into_bytes()
        });
        let auth = backend(|seen| format!("HTTP/1.1 200 OK\r\nremote-user: {}\r\ncontent-length: 0\r\n\r\n", seen.header("cookie").unwrap_or_default()).into_bytes());
        let p = proxy(&sites(&format!("    cache: {{ size: 10m }}\n{ALL}"), app.addr, auth.addr), HttpOptions::default());
        for user in ["anna", "boris", "anna"] {
            let resp = client(move || one(p, &get("/", &format!("cookie: {user}\r\n")))).await.unwrap();
            assert_eq!(resp.body, user.as_bytes());
        }
    });
}

#[test]
fn clients_of_http2_and_http3_are_asked_about_as_well() {
    rt::block_on(async {
        let (app, auth) = (backend(|_| ok("secret")), login());
        let yaml = sites(ALL, app.addr, auth.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let mut c = h2c::Client::connect(p);
            let (no, yes) = (c.send("GET", "a.test", "/2", &[], None), c.send("POST", "a.test", "/2", &[("cookie", "ok"), ("remote-user", "root")], Some(b"body")));
            let no = c.read(no);
            assert_eq!((no.status, no.header("location"), no.body.as_slice()), (302, Some("https://login.test/"), &b"login"[..]));
            let yes = c.read(yes);
            assert_eq!((yes.status, yes.body.as_slice()), (200, &b"secret"[..]));
        })
        .await;
        let c = h3c::Client::connect(front3(&service(&yaml, HttpOptions::default()), &["a.test"], None, Settings::default()), "a.test").await;
        let no = c.read(c.send("GET", "a.test", "/3", &[], None)).await;
        assert_eq!((no.status, no.header("location")), (302, Some("https://login.test/")));
        let yes = c.read(c.send("GET", "a.test", "/3", &[("cookie", "ok"), ("remote-user", "root")], None)).await;
        assert_eq!((yes.status, yes.body.as_slice()), (200, &b"secret"[..]));
        let seen = app.seen.borrow();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|s| s.header("remote-user").as_deref() == Some("anna") && !s.head.contains("root")));
        assert_eq!(seen[0].body, b"body");
        let last = auth.seen.borrow().last().unwrap().clone();
        assert_eq!((last.header("x-forwarded-uri").as_deref(), last.header("x-original-url").as_deref()), (Some("/3"), Some("https://a.test/3")));
    });
}

/// A service may take credentials for those of the whole connection (Negotiate, NTLM). A question about
/// somebody else must not go over it.
#[test]
fn who_has_signed_in_vouches_for_nobody_else() {
    rt::block_on(async {
        let app = backend(|_| ok("secret"));
        let p = proxy(&sites(ALL, app.addr, crate::own_connections::signs_connections_in()), HttpOptions::default());
        let ask = move |fields: &'static str| client(move || one(p, &get("/", fields)).unwrap().status);
        assert_eq!(ask("authorization: Negotiate user=bob\r\n").await, 200);
        for _ in 0..3 {
            assert_eq!(ask("").await, 401, "eve has shown nothing");
        }
    });
}

/// A service with rules by network must hear of the client, not of the proxy before us.
#[test]
fn the_service_hears_the_address_that_the_rules_have_set() {
    rt::block_on(async {
        let (app, auth, p) = setup(&format!("    http_request: [\"set-src req.hdr(x-real)\"]\n{ALL}"));
        assert_eq!(client(move || one(p, &get("/", "cookie: ok\r\nx-real: 203.0.113.9\r\n"))).await.unwrap().status, 200);
        for seen in [&auth.seen.borrow()[0], &app.seen.borrow()[0]] {
            assert_eq!(seen.header("x-forwarded-for").as_deref(), Some("203.0.113.9"), "{}", seen.head);
        }
    });
}

/// The application is the same on the routes where nobody is asked, and believes the same fields.
#[test]
fn what_only_the_service_may_say_is_taken_away_where_it_is_not_asked() {
    rt::block_on(async {
        let site = "    forward_auth: { route: sso, copy_headers: [Remote-User] }\n    routes:\n      \
                    - { path: /open, to: [\"APP\"], forward_auth: off }\n      \
                    - { path: /own, to: [\"APP\"], forward_auth: off, http_request: [\"set-header Remote-User guest\"] }\n      \
                    - { path: /other, to: [\"APP\"], forward_auth: { route: sso, copy_headers: [Remote-Groups] } }\n      - { to: [\"APP\"] }";
        let (app, _auth, p) = setup(site);
        client(move || {
            for path in ["/open", "/own", "/other"] {
                let forged = "cookie: ok\r\nremote-user: root\r\nREMOTE_USER: root\r\nx-kept: yes\r\n";
                assert_eq!(one(p, &get(path, forged)).unwrap().status, 200, "{path}");
            }
        })
        .await;
        let seen = app.seen.borrow();
        assert!(seen.iter().all(|s| !s.head.contains("root") && s.header("x-kept").is_some()), "{seen:?}");
        assert_eq!(seen[1].header("remote-user").as_deref(), Some("guest"));
        assert_eq!(seen[2].header("remote-groups").as_deref(), Some("staff"));
    });
}

#[test]
fn a_route_that_cannot_be_asked_is_an_error_with_its_place() {
    for (site, message) in [
        ("    forward_auth: { route: nobody }\n    to: [\"127.0.0.1:1\"]", "нет маршрута с именем \"nobody\""),
        ("    routes:\n      - { name: moved, path: /m, redirect: { to: \"https://b.test/\" } }\n      - { to: [\"127.0.0.1:1\"], forward_auth: { route: moved } }", "нет серверов HTTP"),
    ] {
        let config = uniproxy_config::from_yaml(&sites(site, "127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap()), "t.yaml").unwrap();
        let error = HttpService::build(&config, HttpOptions::default(), |a| match a {
            Address::Ip(at) => Ok(*at),
            other => Err(format!("{other:?}")),
        });
        let error = error.err().expect("an error");
        assert!(error.contains("t.yaml:") && error.contains(message), "{error}");
    }
}
