//! `cache.disk` of a site, as clients of every protocol see it.

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant, SystemTime};

use uniproxy_cache::disk::{Disk, DiskStats, Target, Volume};
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_quic::Settings;
use uniproxy_rt as rt;
use uniproxy_rt::file::{Disk as Wait, File, OwnDir, Stat};

use crate::https::{https_front, tls_request_until};
use crate::support::front3::front3;
use crate::support::{Backend, Resp, admin_of, backend, client, connect, front, front_of, h2c, h3c, ok, one, read_resp, service};

/// A directory of the test's own, removed at its end. The site has its name, too: the caches of all
/// tests are in one process.
struct Place {
    host: String,
    top: PathBuf,
}

impl Place {
    fn new(name: &str) -> Place {
        let top = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("uniproxy-http-cache-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(&top).unwrap();
        Place { host: format!("{name}.test"), top }
    }

    fn yaml(&self, b: SocketAddr, more: &str) -> String {
        let (host, path) = (&self.host, self.top.join("cache"));
        format!("sites:\n  {host}:\n    to: [\"{b}\"]\n    cache: {{ size: 4m, max_age: 1h, disk: {{ path: {}, size: 100m, min_free: 1b }} }}\n{more}", path.display())
    }

    /// The process begins: what an earlier one has left is there.
    async fn start(&self, yaml: &str, opts: HttpOptions) -> Arc<HttpService> {
        let svc = service(yaml, opts);
        svc.make_cache_dirs(None, None).unwrap();
        svc.start_disk_caches().unwrap();
        self.until(|now| !now.loading).await;
        svc
    }

    async fn proxy(&self, b: SocketAddr, more: &str) -> SocketAddr {
        front(&self.start(&self.yaml(b, more), HttpOptions::default()).await, None)
    }

    /// The cache of the last process.
    fn disk(&self) -> Disk {
        uniproxy_cache::disk::all().into_iter().rfind(|disk| disk.name() == self.host).unwrap()
    }

    async fn until(&self, is: impl Fn(&DiskStats) -> bool) -> DiskStats {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let stats = self.disk().stats();
            if is(&stats) {
                return stats;
            }
            assert!(Instant::now() < end, "it did not come to that: {stats:?}");
            rt::sleep(Duration::from_millis(2)).await;
        }
    }

    fn files(&self) -> Vec<PathBuf> {
        fn all(dir: &std::path::Path, to: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) { all(&entry.path(), to) } else { to.push(entry.path()) }
            }
        }
        let mut files = Vec::new();
        all(&self.top.join("cache"), &mut files);
        files
    }

    fn get(&self, p: SocketAddr, path: &str, fields: &str) -> Resp {
        self.ask(p, "GET", path, fields)
    }

    fn ask(&self, p: SocketAddr, method: &str, path: &str, fields: &str) -> Resp {
        let req = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\n{fields}\r\n", self.host);
        one(p, req.as_bytes()).unwrap_or_else(|| panic!("no answer to {method} {path}"))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.top);
    }
}

/// Letters, so that nothing in it looks like the end of a message.
fn letters(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 23) as u8).collect()
}

fn answer(fields: &str, body: &[u8]) -> Vec<u8> {
    let head = format!("HTTP/1.1 200 OK\r\ncache-control: max-age=600\r\n{fields}content-length: {}\r\n\r\n", body.len());
    [head.as_bytes(), body].concat()
}

const LARGE: usize = 1_500_000;

/// `/large` is too large for the memory, and all else is not.
fn origin() -> Backend {
    backend(|seen| match seen.head.split(' ').nth(1).unwrap() {
        "/large" => answer("etag: \"v1\"\r\ncontent-type: video/mp4\r\n", &letters(LARGE)),
        path => answer("content-type: text/plain\r\n", format!("body of {path}").as_bytes()),
    })
}

fn asked(b: &Backend) -> usize {
    b.seen.borrow().len()
}

#[test]
fn what_was_stored_is_given_by_the_next_process() {
    let place = Arc::new(Place::new("restart"));
    rt::block_on(async {
        let b = origin();
        let mut fetched = 0;
        for round in 0..3 {
            let (p, at) = (place.proxy(b.addr, "").await, place.clone());
            client(move || {
                for (path, body) in [("/large", letters(LARGE)), ("/small", b"body of /small".to_vec())] {
                    for again in 0..2 {
                        let r = at.get(p, path, "");
                        assert!(r.status == 200 && r.body == body, "{path}: {}", r.head);
                        if round > 0 || (again > 0 && path == "/small") {
                            assert!(r.header("age").is_some() && r.header("content-type").is_some(), "{path}: {}", r.head);
                        }
                    }
                }
            })
            .await;
            // (The second one may have come before the first was written.)
            place.until(|now| now.files == 2).await;
            if round > 0 {
                assert_eq!(asked(&b), fetched, "nothing more is asked of the server");
                assert!(place.disk().stats().hits >= 3);
            }
            fetched = asked(&b);
        }
    });
}

#[test]
fn clients_of_every_protocol_get_it_from_the_disk() {
    let place = Arc::new(Place::new("protocols"));
    rt::block_on(async {
        let b = origin();
        let (plain, host) = (place.proxy(b.addr, "").await, place.host.clone());
        let at = place.clone();
        client(move || at.get(plain, "/large", "")).await;
        place.until(|now| now.stored == 1).await;
        // Whether a client came over TLS is part of the key.
        let start = || async { place.start(&place.yaml(b.addr, ""), HttpOptions::default()).await };
        let tls = https_front(&start().await, &[&host]);
        let one_tls = |path: &'static str| {
            let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            let host = host.clone();
            async move { tls_request_until(tls, &host, req.as_bytes(), |_| false).await }
        };
        one_tls("/large").await;
        place.until(|now| now.stored == 1).await;
        let quic = front3(&start().await, &[&host], None, Settings::default());
        assert_eq!((asked(&b), place.disk().stats().files), (2, 2));

        let of_disk = letters(LARGE);
        let (wanted, name) = (of_disk.clone(), host.clone());
        client(move || {
            let mut h2 = h2c::Client::connect(plain);
            h2.grant_everything();
            let ids: Vec<u32> = (0..3).map(|_| h2.send("GET", &name, "/large", &[], None)).collect();
            for id in ids {
                let r = h2.read(id);
                assert!(r.status == 200 && r.body == wanted && r.header("age").is_some(), "{:?}", r.headers);
                assert_eq!(r.header("content-length"), Some(LARGE.to_string().as_str()));
            }
            let id = h2.send("GET", &name, "/large", &[("range", "bytes=10-19")], None);
            let r = h2.read(id);
            assert_eq!((r.status, r.body.as_slice(), r.header("content-range")), (206, &wanted[10..20], Some(format!("bytes 10-19/{LARGE}").as_str())));
        })
        .await;
        let r = one_tls("/large").await;
        assert!(r.ends_with(&of_disk) && r.starts_with(b"HTTP/1.1 200 OK\r\n") && String::from_utf8_lossy(&r[..600]).contains("\r\nage: "));
        let h3 = h3c::Client::connect(quic, &host).await;
        let r = h3.read(h3.send("GET", &host, "/large", &[], None)).await;
        assert!(r.status == 200 && r.body == of_disk && r.header("age").is_some(), "{:?}", r.headers);
        let r = h3.read(h3.send("GET", &host, "/large", &[("if-none-match", "\"v1\"")], None)).await;
        assert_eq!((r.status, r.body.len()), (304, 0));
        assert_eq!(asked(&b), 2, "nothing more is asked of the server");
    });
}

/// On one connection: what follows an answer is the next one, whatever that was.
#[test]
fn parts_conditions_and_head_on_one_connection() {
    let place = Arc::new(Place::new("parts"));
    rt::block_on(async {
        let b = origin();
        let (p, at) = (place.proxy(b.addr, "").await, place.clone());
        client(move || at.get(p, "/large", "")).await;
        place.until(|now| now.stored == 1).await;
        let host = place.host.clone();
        client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            let mut ask = |method: &str, fields: &str| {
                s.write_all(format!("{method} /large HTTP/1.1\r\nHost: {host}\r\n{fields}\r\n").as_bytes()).unwrap();
                read_resp(&mut s, &mut pending, method == "HEAD").unwrap()
            };
            let whole = letters(LARGE);
            let part = ask("GET", "Range: bytes=1000000-1000099\r\n");
            assert_eq!((part.status, part.body.as_slice()), (206, &whole[1_000_000..1_000_100]));
            assert_eq!(part.header("content-range"), Some(format!("bytes 1000000-1000099/{LARGE}")));
            let none = ask("GET", "Range: bytes=9999999-\r\n");
            assert_eq!((none.status, none.body.len(), none.header("content-range")), (416, 0, Some(format!("bytes */{LARGE}"))));
            let same = ask("GET", "If-None-Match: \"v1\"\r\n");
            assert_eq!((same.status, same.body.len(), same.header("etag").as_deref()), (304, 0, Some("\"v1\"")));
            let head = ask("HEAD", "");
            assert_eq!((head.status, head.header("content-length")), (200, Some(LARGE.to_string())));
            let changed = ask("GET", "Range: bytes=0-9\r\nIf-Range: \"v0\"\r\n");
            assert!(changed.status == 200 && changed.body == whole);
            let close = ask("GET", "Connection: close\r\n");
            assert!(close.body == whole && close.header("connection").as_deref() == Some("close"), "{}", close.head);
        })
        .await;
        assert_eq!(asked(&b), 1);
    });
}

#[test]
fn every_coding_is_stored_for_those_who_take_it() {
    let place = Arc::new(Place::new("codings"));
    rt::block_on(async {
        let b = backend(|_| answer("content-type: text/plain\r\n", "a line of text\n".repeat(200).as_bytes()));
        for round in 0..2 {
            let (p, at) = (place.proxy(b.addr, "    compress: on\n").await, place.clone());
            client(move || {
                let zipped = at.get(p, "/", "Accept-Encoding: gzip\r\n");
                let plain = at.get(p, "/", "");
                assert_eq!((zipped.header("content-encoding").as_deref(), plain.header("content-encoding")), (Some("gzip"), None));
                let mut out = String::new();
                flate2::read::GzDecoder::new(&zipped.body[..]).read_to_string(&mut out).unwrap();
                assert!(out.as_bytes() == plain.body && out.starts_with("a line"));
                assert_eq!((zipped.header("age").is_some(), plain.header("age").is_some()), (round > 0, round > 0));
            })
            .await;
            place.until(|now| now.files == 2).await;
        }
        assert_eq!(asked(&b), 2);
    });
}

/// What is stored has the new text (`replace`). A process that replaces something else fetches the page again.
#[test]
fn a_page_with_another_text_is_another_page() {
    let place = Arc::new(Place::new("replaced"));
    rt::block_on(async {
        let page = [&b"OLD"[..], &letters(100_000)].concat();
        let b = backend(move |_| answer("content-type: text/html\r\n", &page));
        for (to, fetched) in [("one", 1), ("one", 1), ("two", 2), ("one", 2)] {
            let (p, at) = (place.proxy(b.addr, &format!("    replace: [{{ from: OLD, to: {to} }}]\n")).await, place.clone());
            client(move || {
                let r = at.get(p, "/", "");
                assert!(r.body == [to.as_bytes(), &letters(100_000)].concat(), "{to}: {}", r.head);
            })
            .await;
            place.until(|now| now.files == fetched).await;
            assert_eq!(asked(&b), fetched, "{to}");
        }
    });
}

#[test]
fn an_answer_that_the_server_cuts_is_not_stored() {
    let place = Arc::new(Place::new("cut"));
    rt::block_on(async {
        let b = backend(|_| [&b"HTTP/1.1 200 OK\r\ncache-control: max-age=600\r\nconnection: close\r\ncontent-length: 900000\r\n\r\n"[..], &letters(600_000)].concat());
        let (p, at) = (place.proxy(b.addr, "").await, place.clone());
        client(move || {
            for _ in 0..2 {
                let mut s = connect(p);
                s.write_all(format!("GET /x HTTP/1.1\r\nHost: {}\r\n\r\n", at.host).as_bytes()).unwrap();
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got);
                assert!(got.len() < 900_000 && !String::from_utf8_lossy(&got[..200]).contains("age:"));
            }
        })
        .await;
        place.until(|now| now.bytes == 0).await;
        assert_eq!((asked(&b), place.files().len(), place.disk().stats().stored), (2, 0, 0));
    });
}

/// Whatever a login goes by: what is behind it is for one user.
#[test]
fn what_is_behind_a_login_never_gets_to_the_disk() {
    let place = Arc::new(Place::new("login"));
    rt::block_on(async {
        // The server says that every cache may keep it, which is right for the memory and `Authorization`.
        let public = |body: &[u8]| [&b"HTTP/1.1 200 OK\r\ncache-control: public, max-age=600\r\n"[..], format!("content-length: {}\r\n\r\n", body.len()).as_bytes(), body].concat();
        let b = backend(move |_| public(&letters(100_000)));
        let auth = backend(|_| ok("come in"));
        let yaml = place.yaml(b.addr, "    acls: { mine: \"path_beg /mine\" }\n").replace(
            &format!("    to: [\"{}\"]\n", b.addr),
            &format!("    routes:\n      - {{ path: /mine/*, to: [\"{0}\"], forward_auth: {{ route: sso, uri: /check }} }}\n      - {{ path: /*, to: [\"{0}\"] }}\n", b.addr),
        );
        let yaml = format!("{yaml}  sso.test:\n    routes:\n      - {{ name: sso, to: [\"{}\"] }}\n", auth.addr);
        let (p, at) = (front(&place.start(&yaml, HttpOptions::default()).await, None), place.clone());
        client(move || {
            for _ in 0..2 {
                assert_eq!(at.get(p, "/mine/a", "Cookie: session=1\r\n").status, 200);
                assert_eq!(at.get(p, "/b", "Authorization: Basic eDp5\r\n").status, 200);
            }
            // (This one is stored, so that the test sees what the thread has done before.)
            assert_eq!(at.get(p, "/c", "").status, 200);
        })
        .await;
        place.until(|now| now.stored == 1).await;
        assert_eq!((asked(&auth), asked(&b), place.files().len()), (2, 5, 1));
        let stored = fs::read(&place.files()[0]).unwrap();
        assert!(stored.windows(2).any(|w| w == b"/c"));
    });
}

#[test]
fn a_file_that_is_damaged_is_fetched_again() {
    let place = Arc::new(Place::new("damaged"));
    rt::block_on(async {
        let b = origin();
        let (p, at) = (place.proxy(b.addr, "").await, place.clone());
        client(move || at.get(p, "/large", "")).await;
        place.until(|now| now.stored == 1).await;
        let path = place.files().remove(0);
        fs::File::options().write(true).open(&path).unwrap().set_len(LARGE as u64 / 2).unwrap();
        let at = place.clone();
        client(move || {
            let r = at.get(p, "/large", "");
            assert!(r.body == letters(LARGE) && r.header("age").is_none(), "{}", r.head);
        })
        .await;
        place.until(|now| now.stored == 2).await;
        let at = place.clone();
        client(move || assert!(at.get(p, "/large", "").header("age").is_some())).await;
        assert_eq!(asked(&b), 2);
    });
}

#[test]
fn the_rules_on_what_goes_out_run_on_a_file_and_are_not_in_it() {
    let place = Arc::new(Place::new("after"));
    rt::block_on(async {
        let b = origin();
        let rules = "    response_headers: { set: { x-site: one } }\n    http_after_response:\n      - \"set-header x-after %[req.hdr(x-mark)]\"\n      - \"set-status 204 if { req.hdr(x-mark) none }\"\n";
        let (p, at) = (place.proxy(b.addr, rules).await, place.clone());
        client(move || at.get(p, "/large", "x-mark: first\r\n")).await;
        place.until(|now| now.stored == 1).await;
        let at = place.clone();
        client(move || {
            let r = at.get(p, "/large", "x-mark: second\r\n");
            assert_eq!((r.header("x-after").as_deref(), r.header("x-site").as_deref()), (Some("second"), Some("one")), "{}", r.head);
            assert!(r.body.len() == LARGE && r.header("age").is_some());
            assert_eq!(r.head.matches("x-site").count(), 1);
            let r = at.get(p, "/large", "x-mark: none\r\n");
            assert_eq!((r.status, r.body.len()), (204, 0));
        })
        .await;
        assert_eq!(asked(&b), 1);
    });
}

#[test]
fn a_change_is_forgotten_by_all_threads_and_by_the_next_process() {
    let place = Arc::new(Place::new("change"));
    rt::block_on(async {
        let b = origin();
        let yaml = place.yaml(b.addr, "");
        let svc = place.start(&yaml, HttpOptions { threads: 2, ..HttpOptions::default() }).await;
        let (one, two) = (front_of(&svc, 0), front_of(&svc, 1));
        let at = place.clone();
        client(move || at.get(one, "/large", "")).await;
        place.until(|now| now.stored == 1).await;
        let at = place.clone();
        client(move || {
            assert!(at.get(two, "/large", "").header("age").is_some(), "the other thread has it as well");
            assert_eq!(at.ask(two, "DELETE", "/large", "").status, 200);
            assert!(at.get(one, "/large", "").header("age").is_none());
        })
        .await;
        place.until(|now| now.stored == 2).await;
        let at = place.clone();
        client(move || assert_eq!(at.ask(one, "POST", "/large", "Content-Length: 0\r\n").status, 200)).await;
        place.until(|now| now.files == 0).await;
        while !place.files().is_empty() {
            rt::sleep(Duration::from_millis(2)).await;
        }
        let (p, at) = (place.proxy(b.addr, "").await, place.clone());
        client(move || assert!(at.get(p, "/large", "").header("age").is_none())).await;
    });
}

/// At a reload the old process serves on while the new one begins.
#[test]
fn two_processes_serve_from_one_directory() {
    let place = Arc::new(Place::new("reload"));
    rt::block_on(async {
        let b = origin();
        let (old, at) = (place.proxy(b.addr, "").await, place.clone());
        client(move || at.get(old, "/large", "")).await;
        place.until(|now| now.stored == 1).await;
        // One more server is no other answer, another field is.
        let (new, at) = (place.proxy(b.addr, "").await, place.clone());
        let (other, marked) = (place.clone(), place.proxy(b.addr, "    response_headers: { set: { x-a: b } }\n").await);
        client(move || {
            for p in [old, new, old, new] {
                let r = at.get(p, "/large", "");
                assert!(r.header("age").is_some() && r.body.len() == LARGE, "{}", r.head);
            }
            let r = other.get(marked, "/large", "");
            assert!(r.header("age").is_none() && r.header("x-a").as_deref() == Some("b"), "{}", r.head);
        })
        .await;
        assert_eq!(asked(&b), 2);
    });
}

#[test]
fn a_directory_that_is_not_ours_alone_stops_the_start() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let place = Place::new("refused");
    rt::block_on(async {
        let b = origin();
        let at = place.top.join("cache");
        let start = || {
            let svc = service(&place.yaml(b.addr, ""), HttpOptions::default());
            svc.make_cache_dirs(None, None).and_then(|()| svc.start_disk_caches())
        };
        fs::create_dir(place.top.join("real")).unwrap();
        symlink("real", &at).unwrap();
        let e = start().unwrap_err();
        assert!(e.starts_with(&format!("site refused.test: cache.disk {}: ", at.display())) && e.contains("symbolic link"), "{e}");
        fs::remove_file(&at).unwrap();
        fs::create_dir(&at).unwrap();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o777)).unwrap();
        let e = start().unwrap_err();
        assert!(e.contains("others may write to it"), "{e}");
        fs::remove_dir(&at).unwrap();
        start().unwrap();
        assert_eq!(fs::metadata(&at).unwrap().permissions().mode() & 0o777, 0o700);
    });
}

/// A link on the way is not looked at when the configuration is read.
#[test]
fn two_sites_do_not_share_a_directory_under_two_names() {
    let place = Place::new("twice");
    fs::create_dir(place.top.join("real")).unwrap();
    std::os::unix::fs::symlink("real", place.top.join("link")).unwrap();
    let start = |one: &str, other: &str| {
        let site = |name: &str, at: &str| format!("  {name}.test:\n    to: 127.0.0.1:1\n    cache: {{ size: 1m, disk: {{ path: {}, size: 50m }} }}\n", place.top.join(at).display());
        let svc = service(&format!("sites:\n{}{}", site("a", one), site("b", other)), HttpOptions::default());
        svc.make_cache_dirs(None, None).and_then(|()| svc.start_disk_caches())
    };
    rt::block_on(async {
        let e = start("real/cache", "link/cache").unwrap_err();
        assert!(e.starts_with("site b.test: cache.disk ") && e.contains("it is the same directory as") && e.contains("real/cache"), "{e}");
        start("real/one", "link/other").unwrap();
    });
}

#[test]
fn the_operator_sees_the_cache_and_clears_it() {
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    let place = Arc::new(Place::new("operator"));
    rt::block_on(async {
        let b = origin();
        let svc = place.start(&place.yaml(b.addr, ""), HttpOptions::default()).await;
        let (p, admin) = (front(&svc, None), admin_of(&svc, Some(TOKEN)));
        let command = move |cmd: &str, token: bool| {
            let bearer = if token { format!("Authorization: Bearer {TOKEN}\r\n") } else { String::new() };
            let req = format!("POST /api HTTP/1.1\r\nHost: localhost\r\n{bearer}Content-Length: {}\r\n\r\n{cmd}", cmd.len());
            String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
        };
        let metric = move |name: &str| {
            let page = String::from_utf8(one(admin, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap().body).unwrap();
            let line = page.lines().find_map(|l| l.strip_prefix(&format!("uniproxy_cache_disk_{name}{{site=\"operator.test\"}} "))?.parse::<u64>().ok());
            line.unwrap_or_else(|| panic!("{name}: {page}"))
        };
        let at = place.clone();
        client(move || (at.get(p, "/large", ""), at.get(p, "/small", ""))).await;
        place.until(|now| now.files == 2).await;
        let at = place.clone();
        client(move || {
            at.get(p, "/large", "");
            let shown = command("show cache", true);
            let line = shown.lines().find(|l| l.starts_with("operator.test (disk, files:2, bytes:")).unwrap_or_else(|| panic!("{shown}"));
            assert!(line.ends_with(", size:104857600, hits:1, misses:2, stored:2, given up:0, evicted:0)"), "{line}");
            assert_eq!(["files", "hits_total", "misses_total", "stored_total", "given_up_total", "limit_bytes"].map(metric), [2, 1, 2, 2, 0, 104_857_600]);
            assert!(metric("bytes") > LARGE as u64);

            for each in ["show cache", "clear cache"] {
                assert!(command(each, false).contains("Permission denied"), "{}", command(each, false));
            }
            assert!(command("clear cache none.test", true).contains("No such cache."));
            assert!(at.get(p, "/large", "").header("age").is_some() && at.get(p, "/small", "").header("age").is_some());
            let said = command("clear cache operator.test", true);
            assert!(said.starts_with("1 entries in memory, 2 files of "), "{said}");
            assert!(at.get(p, "/large", "").header("age").is_none() && at.get(p, "/small", "").header("age").is_none());
        })
        .await;
        place.until(|now| now.stored == 4 && now.files == 2).await;
        while place.files().len() != 2 {
            rt::sleep(Duration::from_millis(2)).await;
        }
    });
}

/// Alone, a client gets its answer whether the disk keeps up or not. Fetched for all, it comes at the pace of the disk,
/// and gets there.
#[test]
fn what_is_fetched_for_all_waits_for_the_disk() {
    const HUGE: usize = 45_000_000;
    let place = Arc::new(Place::new("pace"));
    rt::block_on(async {
        let b = backend(|_| answer("", &letters(HUGE)));
        let yaml = place.yaml(b.addr, "").replace("cache: { size: 4m,", "cache: { coalesce: true, size: 4m,").replace("size: 100m,", "size: 100m, max_object: 50m,");
        let (p, at) = (front(&place.start(&yaml, HttpOptions::default()).await, None), place.clone());
        client(move || {
            let all: Vec<_> = (0..4).map(|_| at.clone()).map(|at| std::thread::spawn(move || at.get(p, "/huge", ""))).collect();
            assert!(all.into_iter().all(|one| one.join().unwrap().body == letters(HUGE)));
        })
        .await;
        let stats = place.until(|now| now.stored + now.given_up == 1).await;
        assert_eq!((stats.stored, asked(&b)), (1, 1), "{stats:?}");
    });
}

/// A disk that does nothing while it is stuck.
struct Slow(OwnDir, Arc<AtomicBool>);

struct SlowFile(Box<dyn Target>, Arc<AtomicBool>);

fn wait(stuck: &AtomicBool) {
    while stuck.load(SeqCst) {
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl Target for SlowFile {
    fn stat(&self) -> std::io::Result<Stat> {
        self.0.stat()
    }
    fn write(&mut self, bytes: &[u8], at: u64) -> std::io::Result<()> {
        wait(&self.1);
        self.0.write(bytes, at)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
    fn finish(&mut self, time: SystemTime) -> std::io::Result<Stat> {
        self.0.finish(time)
    }
}

impl Volume for Slow {
    fn create(&self, name: &str) -> std::io::Result<Box<dyn Target>> {
        Volume::create(&self.0, name).map(|file| Box::new(SlowFile(file, self.1.clone())) as Box<dyn Target>)
    }
    fn change(&self, name: &str) -> std::io::Result<Box<dyn Target>> {
        Volume::change(&self.0, name).map(|file| Box::new(SlowFile(file, self.1.clone())) as Box<dyn Target>)
    }
    fn read(&self, name: &str, how: Wait) -> std::io::Result<File> {
        if how == Wait::Never {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        wait(&self.1);
        self.0.read(name, how)
    }
    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.0.rename(from, to)
    }
    fn remove(&self, name: &str) -> std::io::Result<()> {
        self.0.remove(name)
    }
    fn remove_dir(&self, name: &str) -> std::io::Result<()> {
        self.0.remove_dir(name)
    }
    fn stat(&self, name: &str) -> std::io::Result<Stat> {
        self.0.stat(name)
    }
    fn each(&self, name: &str, each: &mut dyn FnMut(&[u8], &Stat) -> bool) -> std::io::Result<()> {
        self.0.each(name, each)
    }
    fn free(&self) -> std::io::Result<u64> {
        self.0.free()
    }
}

/// A disk that hangs costs the first who asks two seconds, and nobody else anything.
#[test]
fn a_disk_that_hangs_does_not_hold_up_the_clients() {
    const HUGE: usize = 10_000_000;
    let (place, stuck) = (Arc::new(Place::new("hangs")), Arc::new(AtomicBool::new(false)));
    rt::block_on(async {
        let b = backend(|seen| if seen.head.starts_with("GET /huge") { answer("", &letters(HUGE)) } else { answer("", &letters(LARGE)) });
        let svc = service(&place.yaml(b.addr, ""), HttpOptions::default());
        svc.make_cache_dirs(None, None).unwrap();
        svc.start_disk_caches_in(|path| Ok(Box::new(Slow(OwnDir::open(path)?, stuck.clone())))).unwrap();
        let (p, at) = (front(&svc, None), place.clone());
        client(move || at.get(p, "/large", "")).await;
        place.until(|now| now.stored == 1).await;
        stuck.store(true, SeqCst);
        let at = place.clone();
        client(move || {
            let took = |path: &str, len: usize| {
                let began = Instant::now();
                let r = at.get(p, path, "");
                assert!(r.status == 200 && r.body.len() == len && r.header("age").is_none(), "{path}: {}", r.head);
                began.elapsed()
            };
            // It is stored as long as there is a place for what waits, and given up then.
            assert!(took("/huge", HUGE) < Duration::from_secs(4));
            let first = took("/large", LARGE);
            assert!(first > Duration::from_millis(1900) && first < Duration::from_secs(4), "{first:?}");
            assert!((0..5).all(|_| took("/large", LARGE) < Duration::from_millis(900)));
        })
        .await;
        assert_eq!(place.disk().stats().given_up, 1);
        stuck.store(false, SeqCst);
        place.until(|now| now.bytes < 2 * LARGE as u64).await;
    });
}
