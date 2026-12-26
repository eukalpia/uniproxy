//! What the cache has done, for rules, the log, `/metrics` and `show cache`.

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support::origin::{Step, answer, origin};
use crate::support::*;

fn get(p: SocketAddr, path: &str, fields: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nHost: told.test\r\n{fields}\r\n").as_bytes()).unwrap()
}

#[test]
fn every_request_is_counted_once_as_what_it_was() {
    rt::block_on(async {
        // Good for a second. After that one is renewed, one is replaced, and for one the server is away.
        let b = origin(|head, _| {
            let path = head.split(' ').nth(1).unwrap().to_owned();
            let is_question = head.contains("if-none-match");
            let fields = "cache-control: max-age=1\r\netag: \"1\"\r\n";
            match path.as_str() {
                "/private" => vec![answer("200 OK", "cache-control: private\r\n", b"x")],
                "/renewed" if is_question => vec![Step::Send(format!("HTTP/1.1 304 Not Modified\r\n{fields}\r\n").into_bytes())],
                "/away" if is_question => vec![answer("503 Bad", "", b"")],
                _ => vec![answer("200 OK", if path == "/behind" { "cache-control: max-age=1, stale-while-revalidate=60\r\n" } else { fields }, b"x")],
            }
        });
        let yaml = format!(
            "log:\n  format: \"%HU %[res.cache_status] %[res.cache_hit] %ts\"\nsites:\n  told.test:\n    to: [\"{}\"]\n    cache: {{ size: 4m, stale: {{ if_error: 1h }} }}\n    http_after_response:\n      - \"set-header x-cache %[res.cache_status]\"\n  other.test:\n    to: [\"{}\"]\n    http_after_response:\n      - \"set-header x-cache none if !{{ res.cache_status -m found }}\"\n",
            b.addr, b.addr
        );
        let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cache-status-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default()).unwrap();
        let svc = service(&yaml, HttpOptions::default());
        let (p, admin) = (front(&svc, Some(logger.handle())), admin_of(&svc, None));
        let mut told = Vec::new();
        let first: [(&'static str, &'static str, &'static str); 9] = [("/private", "", "MISS"), ("/renewed", "", "MISS"), ("/renewed", "", "HIT"), ("/renewed", "If-None-Match: \"1\"\r\n", "HIT"), ("/away", "", "MISS"), ("/replaced", "", "MISS"), ("/behind", "", "MISS"), ("/renewed", "Authorization: Basic eDp5\r\n", "BYPASS"), ("/renewed", "Cache-Control: no-cache\r\n", "BYPASS")];
        let then: [(&'static str, &'static str, &'static str); 4] = [("/renewed", "", "REVALIDATED"), ("/away", "", "STALE"), ("/replaced", "", "EXPIRED"), ("/behind", "", "UPDATING")];
        for round in [&first[..], &then[..]] {
            for &(path, fields, status) in round {
                // (Nothing has gone wrong for any of these clients.)
                told.push(format!("{path} {status} {} --", u8::from(!matches!(status, "MISS" | "EXPIRED" | "BYPASS"))));
                let r = client(move || get(p, path, fields)).await;
                assert_eq!(r.header("x-cache").as_deref(), Some(status), "{path} {fields}: {}", r.head);
            }
            rt::sleep(Duration::from_millis(1100)).await;
        }
        client(move || {
            let r = one(p, b"GET /a HTTP/1.1\r\nHost: other.test\r\n\r\n").unwrap();
            assert_eq!(r.header("x-cache").as_deref(), Some("none"), "a site without a cache");
            let page = String::from_utf8(one(admin, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap().body).unwrap();
            let of = |status: &str| {
                let line = format!("uniproxy_cache_requests_total{{site=\"told.test\",status=\"{status}\"}} ");
                page.lines().find_map(|l| l.strip_prefix(&line)).unwrap_or_else(|| panic!("{status}: {page}")).parse::<u64>().unwrap()
            };
            assert_eq!(["hit", "miss", "expired", "stale", "updating", "revalidated", "bypass"].map(of), [2, 5, 1, 1, 1, 1, 2]);
            assert!(!page.contains("other.test\",status"), "{page}");
        })
        .await;
        logged(&path, told.len() + 1).await;
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(text.lines().take(told.len()).collect::<Vec<_>>(), told, "{text}");
    });
}
