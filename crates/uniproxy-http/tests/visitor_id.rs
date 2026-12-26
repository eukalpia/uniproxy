//! `visitor_id`: a cookie that tells one visitor from another.

use std::net::SocketAddr;

use crate::support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn ask(p: SocketAddr, path: &str, fields: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{fields}\r\n").as_bytes()).unwrap()
}

/// The id that an answer gives, and the rest of the cookie.
fn given(r: &Resp) -> Option<(String, String)> {
    let cookie = r.header("set-cookie")?;
    let (id, rest) = cookie.strip_prefix("visitor=").unwrap().split_once("; ").unwrap();
    assert_eq!((id.len(), id.as_bytes()[14]), (36, b'4'), "{id}");
    Some((id.to_owned(), rest.to_owned()))
}

#[test]
fn a_visitor_gets_one_id_and_keeps_it() {
    rt::block_on(async {
        let b = backend(|_| ok("page"));
        let yaml = format!(
            "sites:\n  a.test:\n    visitor_id: on\n    to: [\"{}\"]\n    http_request:\n      - \"deny if {{ path /no }}\"\n      - \"set-header x-visitor %[var(txn.visitor_id)]\"\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let (first, second) = client(move || {
            let (first, rest) = given(&ask(p, "/", "")).expect("a new visitor");
            assert_eq!(rest, "Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly; Secure");
            let mine = format!("cookie: a=1; visitor={first}; b=2\r\n");
            assert_eq!(given(&ask(p, "/", &mine)), None);
            // What is not one of ours is not believed.
            let mut all = vec![first.clone()];
            for bad in ["", "x", "00000000-0000-0000-0000-000000000000", "%3Cscript%3E", &format!("{first}0"), &first.to_uppercase()] {
                all.push(given(&ask(p, "/", &format!("cookie: visitor={bad}\r\n"))).expect(bad).0);
            }
            // Who is turned away is a visitor too.
            let refused = ask(p, "/no", "");
            assert_eq!(refused.status, 403);
            all.push(given(&refused).unwrap().0);
            let second = all[1].clone();
            all.sort();
            all.dedup();
            assert_eq!(all.len(), 8, "everybody has another one");
            (first, second)
        })
        .await;
        let seen: Vec<_> = b.seen.borrow().iter().map(|s| s.header("x-visitor").unwrap()).collect();
        assert_eq!(seen[..3], [first.clone(), first, second], "the server hears of it at the first visit already");
    });
}

/// The value that is looked at is the one that is taken.
#[test]
fn one_good_cookie_does_not_vouch_for_another() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.header("x-visitor").unwrap_or_default()));
        let p = proxy(&format!("sites:\n  a.test:\n    visitor_id: on\n    to: [\"{}\"]\n    http_request:\n      - \"set-header x-visitor %[var(txn.visitor_id)]\"\n", b.addr), HttpOptions::default());
        client(move || {
            let good = given(&ask(p, "/", "")).unwrap().0;
            let of = |fields: &str| String::from_utf8(ask(p, "/", fields).body).unwrap();
            for fields in [format!("cookie: visitor={good}; visitor=forged\r\n"), format!("cookie: visitor={good}\r\ncookie: visitor=forged\r\n")] {
                let id = of(&fields);
                assert!(id.len() == 36 && id != good, "{id}");
            }
            // One that is left over from another path or domain does no harm.
            assert_eq!(of(&format!("cookie: visitor=forged; visitor={good}\r\n")), good);
            assert_eq!(of(&format!("cookie: visitor={good}; visitor={good}\r\n")), good);
        })
        .await;
    });
}

/// The fields that the configuration adds count like those of the server.
#[test]
fn an_answer_that_is_made_public_has_no_id_of_anybody() {
    let dir = std::env::temp_dir().join(format!("uniproxy-visitor-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), "file").unwrap();
    rt::block_on(async {
        let b = backend(|_| ok("page"));
        let public = "response_headers: { set: { cache-control: \"public, max-age=60\" } }";
        let yaml = format!(
            "sites:\n  a.test:\n    visitor_id: on\n    http_after_response:\n      - \"set-header x-seen %[res.fhdr(cache-control)]\"\n    routes:\n      - {{ path: /files/*, files: {{ root: \"{}\", strip: true }}, {public} }}\n      - {{ path: /public, to: [\"{addr}\"], {public} }}\n      - {{ to: [\"{addr}\"] }}\n",
            dir.display(),
            addr = b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            for (path, status) in [("/files/a.txt", 200), ("/public", 200)] {
                let r = ask(p, path, "");
                assert_eq!((r.status, given(&r), r.header("x-seen").as_deref()), (status, None, Some("public, max-age=60")), "{path}");
                assert_eq!(r.head.to_ascii_lowercase().matches("cache-control:").count(), 1, "{}", r.head);
            }
            assert!(given(&ask(p, "/", "")).is_some());
        })
        .await;
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_cache_gives_nobody_the_id_of_another() {
    rt::block_on(async {
        let b = backend(|s| {
            let control = if s.head.starts_with("GET /public") { "public, max-age=60" } else { "max-age=60" };
            format!("HTTP/1.1 200 OK\r\ncache-control: {control}\r\ncontent-length: 2\r\n\r\nhi").into_bytes()
        });
        let p = proxy(&format!("sites:\n  a.test:\n    visitor_id: on\n    cache: {{ size: 1m }}\n    to: [\"{}\"]\n", b.addr), HttpOptions::default());
        client(move || {
            let ids: Vec<_> = (0..3).map(|_| given(&ask(p, "/", "")).unwrap().0).collect();
            assert!(ids[0] != ids[1] && ids[1] != ids[2]);
            // What a cache on the way may give to others has none at all.
            assert_eq!(given(&ask(p, "/public", "")), None);
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 2, "the answers come from the cache");
    });
}

#[test]
fn the_log_has_it() {
    let known = "0a1b2c3d-1111-4222-8333-444455556666";
    let b = answering(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
    let lines = log_lines("%[var(txn.visitor_id)] new=%[var(txn.visitor_new)]", &format!("    visitor_id: {{ name: visitor }}\n    to: [\"{b}\"]\n"), 2, move |p| {
        ask(p, "/", &format!("cookie: visitor={known}\r\n"));
        ask(p, "/", "");
    });
    assert_eq!(lines[0], format!("{known} new=-"));
    let (id, new) = lines[1].split_once(" new=").unwrap();
    assert!(id == new && id.len() == 36, "{}", lines[1]);
}
