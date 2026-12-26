use crate::support;

use std::net::SocketAddr;

use support::*;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Starts the admin endpoint of a proxy whose one site points at `b`.
fn admin_for(b: &Backend, token: Option<&str>) -> SocketAddr {
    let yaml = format!(
        "sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n",
        b.addr
    );
    let cfg = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let svc = HttpService::build(&cfg, HttpOptions::default(), |x| match x {
        uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .unwrap();
    admin_of(&svc, token)
}

fn get(admin: SocketAddr, path: &str) -> Resp {
    one(
        admin,
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
    )
    .expect("a response")
}

fn api(admin: SocketAddr, cmd: &str, token: Option<&str>) -> Resp {
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST /api HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: {}\r\n\r\n{cmd}",
        cmd.len()
    );
    one(admin, req.as_bytes()).expect("a response")
}

fn text(r: &Resp) -> String {
    String::from_utf8(r.body.clone()).expect("utf-8 body")
}

#[test]
fn ui_page_is_served_with_its_security_headers() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let admin = admin_for(&b, None);
        let r = client(move || get(admin, "/ui")).await;
        assert_eq!(r.status, 200);
        assert!(
            r.header("content-type").unwrap().starts_with("text/html"),
            "{:?}",
            r.header("content-type")
        );
        assert_eq!(r.header("content-security-policy").as_deref(), Some(CSP));
        assert_eq!(
            r.header("x-content-type-options").as_deref(),
            Some("nosniff")
        );
        assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
        assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
        let html = text(&r);
        assert!(
            html.contains("<script src=\"/ui/app.js\""),
            "page loads its script from this origin"
        );
        assert!(
            html.contains("<link rel=\"stylesheet\" href=\"/ui/app.css\">"),
            "page loads its style from this origin"
        );
    });
}

#[test]
fn ui_script_and_style_are_served_with_their_types_and_the_same_policy() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let admin = admin_for(&b, None);
        let (js, css) = client(move || (get(admin, "/ui/app.js"), get(admin, "/ui/app.css"))).await;
        assert_eq!(js.status, 200);
        assert_eq!(
            js.header("content-type").as_deref(),
            Some("text/javascript; charset=utf-8")
        );
        assert_eq!(js.header("content-security-policy").as_deref(), Some(CSP));
        assert_eq!(css.status, 200);
        assert_eq!(
            css.header("content-type").as_deref(),
            Some("text/css; charset=utf-8")
        );
        assert_eq!(css.header("content-security-policy").as_deref(), Some(CSP));
        assert!(!text(&js).is_empty() && !text(&css).is_empty());
    });
}

#[test]
fn root_redirects_to_the_ui_and_unknown_ui_paths_are_not_found() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let admin = admin_for(&b, None);
        let (root, query, missing) = client(move || {
            (
                get(admin, "/"),
                get(admin, "/?x=1"),
                get(admin, "/ui/nope.js"),
            )
        })
        .await;
        assert_eq!(root.status, 302);
        assert_eq!(root.header("location").as_deref(), Some("/ui"));
        assert_eq!(
            query.status, 302,
            "a query string does not change the redirect"
        );
        assert_eq!(missing.status, 404);
    });
}

#[test]
fn dashboard_files_have_no_third_party_urls() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let admin = admin_for(&b, None);
        let (html, js, css) = client(move || {
            (
                get(admin, "/ui"),
                get(admin, "/ui/app.js"),
                get(admin, "/ui/app.css"),
            )
        })
        .await;
        for (name, body) in [
            ("index.html", text(&html)),
            ("app.js", text(&js)),
            ("app.css", text(&css)),
        ] {
            assert!(!body.contains("http://"), "{name} has an http:// URL");
            assert!(!body.contains("https://"), "{name} has an https:// URL");
            assert!(
                !body.contains("//cdn") && !body.contains("url("),
                "{name} loads something by URL"
            );
        }
    });
}

#[test]
fn dashboard_script_has_no_unsafe_sinks() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let admin = admin_for(&b, None);
        let js = client(move || text(&get(admin, "/ui/app.js"))).await;
        for banned in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "localStorage",
            "srcdoc",
        ] {
            assert!(!js.contains(banned), "app.js contains {banned}");
        }
        assert!(
            js.contains("credentials: 'omit'"),
            "requests must omit credentials"
        );
        assert!(
            js.contains("sessionStorage"),
            "the token lives in sessionStorage"
        );
    });
}

/// The buttons of a server work when its name and that of its backend may go into a command as they are.
#[test]
fn dashboard_commands_take_the_names_of_routes_and_of_sockets() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let admin = admin_for(&b, None);
        let js = client(move || text(&get(admin, "/ui/app.js"))).await;
        let class = js.split("SAFE_NAME = /^[").nth(1).and_then(|s| s.split("]{1,200}$/").next()).expect("the names it takes");
        // Without a class like \s, a negation, and what splits, ends or quotes a command.
        let letters = class.replace("\\/", "/").replace("\\[", "[").replace("\\]", "]");
        assert!(letters.contains('/') && !letters.starts_with('^'), "{class}");
        assert!(letters.chars().all(|c| c.is_ascii_alphanumeric() || "._:#/[]-".contains(c)), "{class}");
    });
}

#[test]
fn dashboard_reads_the_fields_it_needs_and_its_commands_work_with_the_names_stats_report() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let admin = admin_for(&b, Some(TOKEN));
        let srv = b.addr.to_string();
        let be = "a.test";
        let cmd = format!("set server {be}/{srv} state maint");
        let (stats, info, state_before, denied, done, state_after) = client(move || {
            (
                text(&get(admin, "/stats.json")),
                text(&api(admin, "show info", None)),
                text(&api(admin, "show servers state", None)),
                text(&api(admin, &cmd, None)),
                text(&api(admin, &cmd, Some(TOKEN))),
                text(&api(admin, "show servers state", None)),
            )
        })
        .await;
        // stats.json: the keys the page reads.
        for key in [
            "\"frontends\":[",
            "\"backends\":[",
            "\"servers\":[",
            "\"requests_rate\":",
            "\"responses\":{",
            "\"total_time\":{",
            "\"mean_ms\":",
            "\"p99_ms\":",
            "\"last_change_secs\":",
        ] {
            assert!(stats.contains(key), "stats.json lacks {key}: {stats}");
        }
        assert!(
            stats.contains(&format!("\"name\":\"{srv}\"")),
            "server name: {stats}"
        );
        assert!(
            stats.contains(&format!("\"name\":\"{be}\""))
                || stats.contains("\"backend\":\"a.test\""),
            "backend name: {stats}"
        );
        // show info: the "Name: value" lines the header reads.
        for key in [
            "Version: ",
            "Uptime: ",
            "CurrConns: ",
            "Maxconn: ",
            "Nbthread: ",
        ] {
            assert!(info.contains(key), "show info lacks {key}: {info}");
        }
        // show servers state: field 1 is the backend, field 3 the server, field 6 the admin bits.
        let line = state_before
            .lines()
            .find(|l| l.contains(&srv))
            .expect("server row");
        let f: Vec<&str> = line.split(' ').collect();
        assert_eq!(f[1], be);
        assert_eq!(f[3], srv);
        assert_eq!(f[6], "0", "ready before the change");
        // The page sends `set server <backend>/<server> state ...`. Without a token: denied.
        assert!(denied.contains("denied"), "{denied}");
        assert!(!done.contains("denied"), "{done}");
        let line = state_after
            .lines()
            .find(|l| l.contains(&srv))
            .expect("server row");
        assert_eq!(
            line.split(' ').nth(6),
            Some("1"),
            "maint after the change: {state_after}"
        );
    });
}
