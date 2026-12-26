//! Files from the disk (`files` of a route), as clients of every protocol see them.

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use uniproxy_http::HttpOptions;
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

use crate::https::{https_proxy, tls_request_until};
use crate::support::front3::front3;
use crate::support::h2c::Client;
use crate::support::{Resp, backend, client, closed, connect, h3c, log_lines, ok, one, proxy, read_resp, service};

/// A directory of the test's own, removed at its end.
struct Site(PathBuf);

impl Site {
    fn new(name: &str, files: &[(&str, &[u8])]) -> Site {
        let dir = std::env::temp_dir().join(format!("uniproxy-files-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("www")).unwrap();
        let site = Site(dir);
        for (name, text) in files {
            site.put(name, text);
        }
        site
    }

    fn root(&self) -> PathBuf {
        self.0.join("www")
    }

    fn put(&self, name: &str, text: &[u8]) {
        let path = self.root().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// A configuration with these files alone, and `more` of their block.
    fn yaml(&self, more: &str) -> String {
        format!("sites:\n  a.test:\n    files: {{ root: {}{more} }}\n", self.root().display())
    }

    fn proxy(&self, more: &str) -> SocketAddr {
        proxy(&self.yaml(more), HttpOptions::default())
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ask(p: SocketAddr, method: &str, path: &str, fields: &str) -> Resp {
    one(p, format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").as_bytes()).unwrap_or_else(|| panic!("no answer to {method} {path}"))
}

fn get(p: SocketAddr, path: &str) -> Resp {
    ask(p, "GET", path, "")
}

/// Letters, so that nothing in it looks like the end of a message.
fn letters(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 23) as u8).collect()
}

fn age(path: &Path, back: Duration) {
    fs::File::options().write(true).open(path).unwrap().set_modified(SystemTime::now() - back).unwrap();
}

#[test]
fn a_file_with_everything_that_describes_it() {
    let site = Site::new("whole", &[("index.html", b"<h1>home</h1>"), ("a/b.css", b"p{}"), ("a/index.html", b"in a"), ("x.unknown", b"?")]);
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            // The first is from the disk, the second from memory: nobody can tell.
            let mut heads = Vec::new();
            for _ in 0..2 {
                s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                let r = read_resp(&mut s, &mut pending, false).unwrap();
                assert_eq!((r.status, r.body.as_slice()), (200, &b"<h1>home</h1>"[..]));
                assert_eq!(r.header("content-type").as_deref(), Some("text/html; charset=utf-8"));
                assert_eq!((r.header("content-length").as_deref(), r.header("accept-ranges").as_deref()), (Some("13"), Some("bytes")));
                assert!(r.header("last-modified").is_some() && r.header("date").is_some(), "{}", r.head);
                assert!(r.header("etag").unwrap().starts_with('"'));
                assert!(r.header("connection").is_none() && r.header("transfer-encoding").is_none(), "{}", r.head);
                heads.push(r.header("etag"));
            }
            assert_eq!(heads[0], heads[1]);
            s.write_all(b"HEAD /a/b.css HTTP/1.1\r\nHost: a.test\r\n\r\nGET /a/ HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let head = read_resp(&mut s, &mut pending, true).unwrap();
            assert_eq!((head.status, head.header("content-length").as_deref()), (200, Some("3")));
            assert_eq!(read_resp(&mut s, &mut pending, false).unwrap().body, b"in a");
            assert_eq!(get(p, "/x.unknown").header("content-type").as_deref(), Some("application/octet-stream"));
        })
        .await;
    });
}

#[test]
fn what_is_not_there_and_what_is_nobodys_business() {
    let site = Site::new("refused", &[("index.html", b"home"), (".env", b"KEY"), (".git/config", b"x"), (".well-known/a", b"known"), ("i.php", b"<?php"), ("docs/a", b"a"), ("sub/i.html", b"i")]);
    fs::write(site.0.join("secret"), "secret").unwrap();
    std::os::unix::fs::symlink("../secret", site.root().join("out")).unwrap();
    std::os::unix::fs::symlink("index.html", site.root().join("in")).unwrap();
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            for path in ["/none", "/none/", "/index.html/", "/index.html/x", "/.env", "/.git/config", "/%2Eenv", "/i.php", "/out", "/docs", "/docs/", "/%2e%2e/secret", "/..%2fsecret", "/a%00b", "/docs/..%5c..%5csecret", "/%c0%ae%c0%ae/secret"] {
                let r = get(p, path);
                let body = String::from_utf8_lossy(&r.body).into_owned();
                // What is only another spelling is sent to the right one, which is not there either;
                // hidden dots are no request at all, on any route.
                assert!([404, 308, 400].contains(&r.status), "{path}: {}", r.status);
                assert!(!["KEY", "secret", "<?php"].iter().any(|s| body.contains(s)), "{path}: {body}");
                if r.status == 308 {
                    let at = r.header("location").unwrap();
                    assert!(at.starts_with('/') && !at.starts_with("//"), "{path}: {at}");
                    assert_eq!(get(p, &at).status, 404, "{path} -> {at}");
                }
            }
            assert_eq!(get(p, "/in").body, b"home", "a link that stays inside");
            assert_eq!(get(p, "/.well-known/a").body, b"known");
            for method in ["POST", "DELETE", "OPTIONS"] {
                let r = ask(p, method, "/", "Content-Length: 0\r\n");
                assert_eq!((r.status, r.header("allow").as_deref()), (405, Some("GET, HEAD")), "{method}");
            }
        })
        .await;
    });
}

#[test]
fn a_path_has_one_spelling_and_a_directory_its_slash() {
    let site = Site::new("spelling", &[("a b/index.html", b"in"), ("x.html", b"x")]);
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            for (path, at) in [("/a%20b", "/a%20b/"), ("/a%20b?q=1&r=/", "/a%20b/?q=1&r=/"), ("//x.html", "/x.html"), ("/%78.html?q", "/x.html?q"), ("//a%20b", "/a%20b")] {
                let r = get(p, path);
                assert_eq!((r.status, r.header("location").as_deref()), (308, Some(at)), "{path}");
            }
            assert_eq!(get(p, "/a%20b/?q=1").body, b"in");
        })
        .await;
    });
}

#[test]
fn conditions_and_ranges() {
    let site = Site::new("parts", &[("a.txt", b"0123456789")]);
    let large = letters(300_000);
    site.put("large", &large);
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            let whole = get(p, "/a.txt");
            let (etag, date) = (whole.header("etag").unwrap(), whole.header("last-modified").unwrap());
            let same = ask(p, "GET", "/a.txt", &format!("If-None-Match: {etag}\r\n"));
            assert_eq!((same.status, same.body.len(), same.header("etag")), (304, 0, Some(etag.clone())));
            assert!(same.header("content-length").is_none(), "{}", same.head);
            assert_eq!(ask(p, "GET", "/a.txt", &format!("If-Modified-Since: {date}\r\n")).status, 304);
            assert_eq!(ask(p, "GET", "/a.txt", "If-None-Match: \"other\"\r\n").status, 200);
            assert_eq!(ask(p, "GET", "/a.txt", "If-Match: \"other\"\r\n").status, 412);

            let part = ask(p, "GET", "/a.txt", "Range: bytes=2-4\r\n");
            assert_eq!((part.status, part.body.as_slice(), part.header("content-range").as_deref()), (206, &b"234"[..], Some("bytes 2-4/10")));
            assert_eq!(ask(p, "GET", "/a.txt", "Range: bytes=-3\r\n").body, b"789");
            assert_eq!(ask(p, "GET", "/a.txt", &format!("Range: bytes=1-1\r\nIf-Range: {etag}\r\n")).body, b"1");
            assert_eq!(ask(p, "GET", "/a.txt", "Range: bytes=1-1\r\nIf-Range: \"old\"\r\n").body, b"0123456789");
            let none = ask(p, "GET", "/a.txt", "Range: bytes=10-\r\n");
            assert_eq!((none.status, none.header("content-range").as_deref()), (416, Some("bytes */10")));

            // From the disk itself: one stretch, and several.
            let part = ask(p, "GET", "/large", "Range: bytes=100000-299998\r\n");
            assert!(part.status == 206 && part.body == large[100_000..299_999]);
            let parts = ask(p, "GET", "/large", "Range: bytes=0-9,100000-250000\r\n");
            assert!(parts.header("content-type").unwrap().starts_with("multipart/byteranges; boundary="));
            assert_eq!(parts.header("content-length").unwrap(), parts.body.len().to_string());
            for part in [&large[..10], &large[100_000..250_001]] {
                assert!(parts.body.windows(part.len()).any(|w| w == part));
            }
        })
        .await;
    });
}

#[test]
fn large_files_arrive_whole_over_every_protocol() {
    let site = Site::new("large", &[("small", b"small")]);
    let large = letters(7_000_001);
    site.put("large", &large);
    let yaml = site.yaml("");
    rt::block_on(async {
        let svc = service(&yaml, HttpOptions::default());
        let (p, tls) = (proxy(&yaml, HttpOptions::default()), https_proxy(&yaml, &["a.test"]));
        let quic = front3(&svc, &["a.test"], None, Settings::default());

        let want = large.clone();
        client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            for path in ["large", "small", "large", "small"] {
                s.write_all(format!("GET /{path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                let r = read_resp(&mut s, &mut pending, false).unwrap();
                assert_eq!(r.header("content-length").unwrap(), r.body.len().to_string());
                assert!(r.body == if path == "large" { &want[..] } else { b"small" }, "{path}");
            }
            let mut h2 = Client::connect(p);
            h2.grant_everything();
            let (one, two) = (h2.send("GET", "a.test", "/large", &[], None), h2.send("GET", "a.test", "/small", &[], None));
            assert!(h2.read(one).body == want);
            assert_eq!(h2.read(two).body, b"small");
        })
        .await;

        let r = tls_request_until(tls, "a.test", b"GET /large HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n", |_| false).await;
        assert!(r.starts_with(b"HTTP/1.1 200 OK\r\n") && r.ends_with(&large));

        let h3 = h3c::Client::connect(quic, "a.test").await;
        assert!(h3.read(h3.send("GET", "a.test", "/large", &[], None)).await.body == large);
        assert_eq!(h3.read(h3.send("GET", "a.test", "/small", &[], None)).await.body, b"small");
    });
}

/// Files that are kept in memory and sent from inside the kernel nevertheless, to a client that asks
/// for many before it takes any.
#[test]
fn files_of_middle_size_arrive_whole() {
    let sizes = [16_383, 16_384, 40_000, 65_536, 65_537];
    let texts: Vec<Vec<u8>> = sizes.iter().map(|&len| letters(len)).collect();
    let files: Vec<(String, &[u8])> = sizes.iter().zip(&texts).map(|(len, text)| (len.to_string(), &text[..])).collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|(name, text)| (name.as_str(), *text)).collect();
    let site = Site::new("middle", &files);
    rt::block_on(async {
        let p = site.proxy("");
        let texts = texts.clone();
        client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            let asked: Vec<usize> = (0..200).map(|i| i % sizes.len()).collect();
            let all: String = asked.iter().map(|&i| format!("GET /{} HTTP/1.1\r\nHost: a.test\r\n\r\n", sizes[i])).collect();
            s.write_all(all.as_bytes()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            for (n, &i) in asked.iter().enumerate() {
                let r = read_resp(&mut s, &mut pending, false).unwrap();
                assert!(r.status == 200 && r.body == texts[i], "answer {n}, of {} bytes", sizes[i]);
            }
            let part = ask(p, "GET", "/40000", "Range: bytes=100-39000\r\n");
            assert!(part.status == 206 && part.body == texts[2][100..=39_000]);
            let parts = ask(p, "GET", "/65536", "Range: bytes=0-20000,30000-60000\r\n");
            assert!(parts.status == 206 && parts.body.windows(30_001).any(|w| *w == texts[3][30_000..=60_000]));
        })
        .await;
    });
}

/// Whoever writes over a file that is served must not mix what it was with what it is.
#[test]
fn a_file_that_is_written_over_is_sent_as_it_was_or_as_it_is() {
    let old = letters(50_000);
    let new = old[..30_000].to_ascii_uppercase();
    let site = Site::new("over", &[("page", &old)]);
    let path = site.root().join("page");
    age(&path, Duration::from_secs(60));
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            assert!((0..3).all(|_| get(p, "/page").body == old));
            fs::write(&path, &new).unwrap();
            let began = Instant::now();
            loop {
                let r = get(p, "/page");
                if r.body == new {
                    break;
                }
                assert!(r.body == old, "{} bytes of something else", r.body.len());
                assert!(began.elapsed() < Duration::from_secs(5), "the old one is still sent");
            }
        })
        .await;
    });
}

#[test]
fn a_changed_file_is_seen_soon() {
    let site = Site::new("changed", &[("small", b"old"), ("large", &letters(200_000)), ("gone", b"here")]);
    let root = site.root();
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            assert_eq!(get(p, "/small").body, b"old");
            assert_eq!(get(p, "/large").body.len(), 200_000);
            assert_eq!(get(p, "/gone").status, 200);
            assert_eq!(get(p, "/new").status, 404);
            let began = Instant::now();
            fs::write(root.join("small"), "newer").unwrap();
            fs::write(root.join("large"), letters(100_000)).unwrap();
            fs::remove_file(root.join("gone")).unwrap();
            fs::write(root.join("new"), "new").unwrap();
            // The length of a large file is told before it is sent: it must be right at once.
            assert_eq!(get(p, "/large").body, letters(100_000));
            assert_eq!(get(p, "/new").body, b"new", "nobody remembers what was not there");
            while get(p, "/small").body != b"newer" || get(p, "/gone").status != 404 {
                assert!(began.elapsed() < Duration::from_secs(5), "the old ones are still sent");
                std::thread::sleep(Duration::from_millis(50));
            }
        })
        .await;
    });
}

/// Half of one file and half of another is worse than a download that ends early: under the same ETag
/// a client would keep it. A file that only loses its name is sent to its end.
#[test]
fn a_file_that_is_written_over_while_it_is_sent_is_cut() {
    const LEN: usize = 24 << 20;
    let site = Site::new("over-mid", &[("a", &vec![b'a'; LEN]), ("b", &vec![b'a'; LEN]), ("c", &vec![b'b'; LEN])]);
    let root = site.root();
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            for (path, written_over) in [("/a", true), ("/b", false)] {
                let mut s = connect(p);
                s.write_all(format!("GET {path} HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n").as_bytes()).unwrap();
                s.read_exact(&mut [0; 1000]).unwrap();
                std::thread::sleep(Duration::from_millis(50));
                match written_over {
                    true => fs::write(root.join("a"), vec![b'b'; LEN]).unwrap(),
                    false => fs::rename(root.join("c"), root.join("b")).unwrap(),
                }
                let mut rest = Vec::new();
                let _ = s.read_to_end(&mut rest);
                // (What the kernel has on the way changes with the file, as it does for everybody.)
                assert_eq!(rest.len() > LEN - 1000, !written_over, "{path}: {}", rest.len());
                assert!(written_over || !rest[1000..].contains(&b'b'), "{path}");
            }
        })
        .await;
    });
}

/// What is not served under its own name does not come out under the name of a link.
#[test]
fn a_link_does_not_lead_to_what_is_hidden() {
    let site = Site::new("links", &[(".env", b"secret"), (".git/config", b"secret"), ("lib/conf.php", b"<?php 1"), ("..2024/page.html", b"page"), ("x.txt", b"x")]);
    let link = |to: &str, name: &str| std::os::unix::fs::symlink(to, site.root().join(name)).unwrap();
    for (to, name) in [(".env", "a.txt"), (".git", "git"), ("lib/conf.php", "conf.txt"), ("../nowhere", "out")] {
        link(to, name);
    }
    // As in a volume of Kubernetes.
    link("..2024", "..data");
    link("..data/page.html", "page.html");
    link("x.txt", "y.txt");
    rt::block_on(async {
        let p = site.proxy(", listing: true");
        client(move || {
            for path in ["/a.txt", "/git/config", "/git/", "/conf.txt", "/out"] {
                assert_eq!(get(p, path).status, 404, "{path}");
            }
            assert_eq!((get(p, "/page.html").body, get(p, "/y.txt").body), (b"page".to_vec(), b"x".to_vec()));
            let list = String::from_utf8(get(p, "/").body).unwrap();
            for (name, shown) in [("a.txt", false), ("git", false), ("conf.txt", false), ("out", false), ("page.html", true), ("y.txt", true)] {
                assert_eq!(list.contains(&format!("\"{name}")) || list.contains(&format!(">{name}")), shown, "{name}: {list}");
            }
        })
        .await;
    });
}

#[test]
fn a_page_for_every_path_that_is_not_there() {
    let site = Site::new("fallback", &[("index.html", b"app"), ("app.js", b"js"), ("img/x", b"x")]);
    rt::block_on(async {
        let p = site.proxy(", fallback: /index.html");
        client(move || {
            assert_eq!(get(p, "/app.js").body, b"js");
            for path in ["/", "/users/7", "/users/", "/img/", "/img"] {
                let r = get(p, path);
                assert_eq!((r.status, r.body.as_slice(), r.header("content-type").as_deref()), (200, &b"app"[..], Some("text/html; charset=utf-8")), "{path}");
            }
            assert_eq!(get(p, "/.env").status, 404, "that is no page of the application");
        })
        .await;
    });
}

#[test]
fn what_is_not_on_the_disk_is_for_the_servers() {
    let site = Site::new("mixed", &[("a.css", b"css"), ("index.php", b"<?php"), ("dir/a", b"a"), ("home/index.html", b"home")]);
    let root = site.root();
    rt::block_on(async move {
        let b = backend(|r| ok(r.head.lines().next().unwrap()));
        let yaml = format!("sites:\n  a.test:\n    files: {}\n    to: [\"{}\"]\n", root.display(), b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            assert_eq!(get(p, "/a.css").body, b"css");
            assert_eq!(get(p, "/home/").body, b"home");
            assert_eq!(get(p, "/home").status, 308);
            // They get it as the client has sent it.
            for path in ["/", "/api?x=1", "/index.php", "/dir/", "/dir", "//a.css", "/%61.css", "/.env"] {
                assert_eq!(String::from_utf8_lossy(&get(p, path).body), format!("GET {path} HTTP/1.1"));
            }
            assert_eq!(ask(p, "POST", "/a.css", "Content-Length: 0\r\n").body, b"POST /a.css HTTP/1.1");
        })
        .await;
    });
}

#[test]
fn compressed_neighbours() {
    let site = Site::new("packed", &[("a.css", b"plain"), ("a.css.br", b"br"), ("a.css.gz", b"gz"), ("b.css", b"plain"), ("b.css.gz", b"old")]);
    age(&site.root().join("b.css.gz"), Duration::from_secs(3600));
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            let with = |path, codings| ask(p, "GET", path, &format!("Accept-Encoding: {codings}\r\n"));
            for (codings, body, token) in [("gzip, br", "br", Some("br")), ("gzip", "gz", Some("gzip")), ("br;q=0, gzip", "gz", Some("gzip")), ("identity", "plain", None)] {
                let r = with("/a.css", codings);
                assert_eq!((r.body.as_slice(), r.header("content-encoding").as_deref()), (body.as_bytes(), token), "{codings}");
                assert_eq!((r.header("vary").as_deref(), r.header("content-type").as_deref()), (Some("Accept-Encoding"), Some("text/css; charset=utf-8")), "{codings}");
            }
            assert_ne!(with("/a.css", "br").header("etag"), with("/a.css", "gzip").header("etag"));
            let old = with("/b.css", "gzip");
            assert_eq!((old.body.as_slice(), old.header("content-encoding")), (&b"plain"[..], None), "made from what the file was before");
        })
        .await;
    });
}

#[test]
fn rules_compression_and_limits_are_those_of_any_response() {
    let text = "<p>a line that is worth compressing</p>\n".repeat(5000);
    let site = Site::new("rules", &[("page.html", text.as_bytes()), ("a.txt", b"a"), ("secret.txt", b"s")]);
    rt::block_on(async {
        let yaml = format!(
            "bandwidth:\n  slow: {{ download: 512000b/s }}\nsites:\n  a.test:\n    compress: on\n    response_headers: {{ set: {{ X-Site: \"1\" }}, remove: [ETag] }}\n    routes:\n      - path: /slow/*\n        files: {{ root: {root}, strip: true }}\n        bandwidth: [slow]\n      - files: {root}\n        http_request:\n          - set-path /a.txt if {{ path /renamed }}\n        http_response:\n          - set-header X-Status %[status]\n          - deny deny_status 403 if {{ capture.req.uri /secret.txt }}\n",
            root = site.root().display()
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let r = ask(p, "GET", "/page.html", "Accept-Encoding: gzip\r\n");
            assert_eq!((r.header("content-encoding").as_deref(), r.header("transfer-encoding").as_deref()), (Some("gzip"), Some("chunked")), "{}", r.head);
            let mut plain = String::new();
            flate2::read::GzDecoder::new(&r.body[..]).read_to_string(&mut plain).unwrap();
            assert_eq!(plain, text);
            assert_eq!((r.header("x-site").as_deref(), r.header("x-status").as_deref(), r.header("etag")), (Some("1"), Some("200"), None));

            let none = get(p, "/none");
            assert_eq!((none.status, none.header("x-site").as_deref(), none.header("x-status").as_deref()), (404, Some("1"), Some("404")), "the page that says so is a response as well");
            assert!(none.header("date").is_some() && none.header("content-length").unwrap() == none.body.len().to_string(), "{}", none.head);

            assert_eq!(get(p, "/renamed").body, b"a");
            assert_eq!(get(p, "/secret.txt").status, 403);

            let began = Instant::now();
            assert_eq!(get(p, "/slow/page.html").body, text.as_bytes(), "the prefix is not in the name on the disk");
            assert!(began.elapsed() > Duration::from_millis(300), "200 KB at 200 KB/s, of which some go at once: {:?}", began.elapsed());
            assert_eq!(get(p, "/slow").status, 404);
        })
        .await;
    });
}

#[test]
fn a_directory_is_listed_if_that_is_wanted() {
    let site = Site::new("listing", &[("d/<b>.txt", b"12"), ("d/.hidden", b""), ("d/i.php", b""), ("d/sub/x", b"")]);
    rt::block_on(async {
        let p = site.proxy(", listing: true");
        client(move || {
            assert_eq!(get(p, "/d").header("location").as_deref(), Some("/d/"));
            let r = get(p, "/d/");
            let page = String::from_utf8_lossy(&r.body).into_owned();
            assert_eq!((r.status, r.header("x-content-type-options").as_deref()), (200, Some("nosniff")));
            assert!(page.contains("&lt;b&gt;.txt") && page.contains("sub/") && !page.contains("<b>"), "{page}");
            assert!(!page.contains("hidden") && !page.contains("i.php"), "{page}");
        })
        .await;
    });
}

#[test]
fn a_client_that_leaves_or_sends_more_than_it_should_harms_nobody() {
    let site = Site::new("leaves", &[("a", b"a"), ("large", &letters(20_000_000))]);
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            for _ in 0..5 {
                let mut s = connect(p);
                s.write_all(b"GET /large HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                s.read_exact(&mut [0; 1000]).unwrap();
            }
            let mut s = connect(p);
            s.write_all(b"GET /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nabcGET /a HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut pending = Vec::new();
            let r = read_resp(&mut s, &mut pending, false).unwrap();
            assert_eq!((r.status, r.header("connection").as_deref()), (200, Some("close")), "nobody reads the body");
            assert!(pending.is_empty() && closed(&mut s));
            assert_eq!(get(p, "/a").body, b"a");
        })
        .await;
    });
}

/// The length is told first: a file that ends before it is an answer that breaks off.
#[test]
fn a_file_cut_while_it_is_sent_breaks_the_connection() {
    let site = Site::new("cut", &[("large", &letters(30_000_000))]);
    let path = site.root().join("large");
    rt::block_on(async {
        let p = site.proxy("");
        client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /large HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            s.read_exact(&mut [0; 1000]).unwrap();
            fs::File::options().write(true).open(path).unwrap().set_len(1000).unwrap();
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest);
            assert!(rest.len() < 29_000_000, "{}", rest.len());
        })
        .await;
    });
}

#[test]
fn a_file_in_the_log() {
    let site = Site::new("log", &[("a.txt", b"0123456789")]);
    let rest = format!("    files: {}\n", site.root().display());
    let lines = log_lines("%HP %ST %ts %s %U", &rest, 2, move |p| {
        assert_eq!(get(p, "/a.txt").status, 200);
        assert_eq!(get(p, "/none").status, 404);
    });
    let start = |line: &str| line.rsplit_once(' ').unwrap().0.to_owned();
    assert_eq!([start(&lines[0]), start(&lines[1])], ["/a.txt 200 LR -", "/none 404 LR -"]);
}

#[test]
fn a_directory_may_give_any_of_its_files() {
    let all = ["a.html", "b.html", "c.html"];
    let mut files: Vec<(&str, &[u8])> = all.iter().map(|name| (*name, name.as_bytes())).collect();
    files.extend([("a.html.gz", &b"packed"[..]), (".hidden", b"no"), ("x.php", b"no"), ("sub/d.html", b"no"), ("only/one.html", b"one")]);
    let site = Site::new("random", &files);
    std::fs::create_dir_all(site.root().join("empty")).unwrap();
    rt::block_on(async {
        let p = site.proxy(", random_index: true");
        client(move || {
            let mut seen = std::collections::BTreeSet::new();
            // (Not all three after so many: once in 10^17 runs.)
            for _ in 0..100 {
                let r = get(p, "/");
                assert_eq!((r.status, r.header("content-type").as_deref()), (200, Some("text/html; charset=utf-8")));
                seen.insert(String::from_utf8(r.body).unwrap());
            }
            assert_eq!(seen.into_iter().collect::<Vec<_>>(), all);
            assert_eq!(get(p, "/only/").body, b"one");
            assert_eq!((get(p, "/only").status, get(p, "/empty/").status, get(p, "/none/").status), (308, 404, 404));
        })
        .await;
    });
}

#[test]
fn several_names_are_tried_for_a_path_that_is_not_there() {
    let site = Site::new("tried", &[("about.html", b"about"), ("blog/post.html", b"post"), ("blog/index.html", b"blog"), ("old/x.txt", b"old x"), ("sub/a", b"a"), ("404.html", b"custom"), (".env.html", b"no")]);
    let root = site.root();
    rt::block_on(async move {
        let p = site.proxy(", fallback: [\"{path}.html\", \"/old/{path}\", \"=410\"]");
        let b = backend(|r| ok(r.head.lines().next().unwrap()));
        let with_servers = proxy(&format!("sites:\n  a.test:\n    files: {{ root: {}, fallback: \"{{path}}.html\" }}\n    to: [\"{}\"]\n", root.display(), b.addr), HttpOptions::default());
        client(move || {
            for (path, status, body) in [("/about", 200, "about"), ("/blog/post", 200, "post"), ("/blog/", 200, "blog"), ("/x.txt", 200, "old x"), ("/%61bout", 308, ""), ("/none", 410, ""), ("/", 410, ""), ("/.env", 404, "")] {
                let r = get(p, path);
                assert_eq!((r.status, status == 200 && r.body != body.as_bytes()), (status, false), "{path}: {}", String::from_utf8_lossy(&r.body));
            }
            assert_eq!(get(p, "/about").header("content-type").as_deref(), Some("text/html; charset=utf-8"));
            assert_eq!(get(with_servers, "/about").body, b"about");
            assert_eq!(get(with_servers, "/api").body, b"GET /api HTTP/1.1");
        })
        .await;
    });
}
