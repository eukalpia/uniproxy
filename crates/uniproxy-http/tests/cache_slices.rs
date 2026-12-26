//! `cache.slice`: who asks for a part of a large file has only the pieces fetched that it lies in.

use std::cell::Cell;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

use crate::support::origin::{Origin, Step, answer, origin};
use crate::support::*;

const MB: usize = 1024 * 1024;
/// Ten pieces and a half.
const LEN: usize = 10 * MB + MB / 2;

/// A directory of the test's own, removed at its end, for a site of the same name.
pub struct Place(PathBuf, String);

impl Place {
    pub fn new(name: &str) -> Place {
        let top = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("uniproxy-slices-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(&top).unwrap();
        Place(top, format!("{name}.test"))
    }

    pub fn start(&self, b: SocketAddr, cache: &str) -> Arc<HttpService> {
        let (path, host) = (self.0.join("cache"), &self.1);
        let yaml = format!(
            "sites:\n  {host}:\n    routes:\n      - to: [\"{b}\"]\n        retries: 0\n        timeouts: {{ request: 3s, idle: 3s }}\n    cache: {{ size: 4m, max_age: 1h, slice: 1m{cache}, disk: {{ path: {}, size: 200m, max_object: 100m, min_free: 1b }} }}\n    http_after_response:\n      - \"set-header x-cache %[res.cache_status]\"\n",
            path.display()
        );
        let svc = service(&yaml, HttpOptions { threads: 2, ..HttpOptions::default() });
        svc.make_cache_dirs(None, None).unwrap();
        svc.start_disk_caches().unwrap();
        svc
    }

    pub fn disk(&self) -> uniproxy_cache::disk::Disk {
        uniproxy_cache::disk::all().into_iter().rfind(|disk| disk.name() == self.1).unwrap()
    }

    /// Waits until there are so many files.
    pub async fn stored(&self, n: usize) {
        let disk = self.disk();
        for _ in 0..5000 {
            if disk.stats().files == n {
                return;
            }
            rt::sleep(Duration::from_millis(2)).await;
        }
        panic!("{:?}, not {n} files", disk.stats());
    }

    pub fn asker(&self) -> Asker {
        Asker(self.1.clone())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
pub struct Asker(String);

impl Asker {
    pub fn get(&self, p: SocketAddr, path: &str, fields: &str) -> Resp {
        one(p, format!("GET {path} HTTP/1.1\r\nHost: {}\r\n{fields}\r\n", self.0).as_bytes()).unwrap_or_else(|| panic!("no answer for {path} {fields}"))
    }

    pub fn part(&self, p: SocketAddr, path: &str, range: &str) -> Resp {
        self.get(p, path, &format!("Range: bytes={range}\r\n"))
    }
}

/// Bytes that tell where they are, of the `version` of the file.
fn film(version: u8) -> Vec<u8> {
    (0..LEN).map(|i| (i / 1000) as u8 ^ (i % 251) as u8 ^ version).collect()
}

/// Where two bodies begin to differ. (Nobody wants to read them.)
#[track_caller]
fn same(got: &[u8], wanted: &[u8], what: &str) {
    let at = got.iter().zip(wanted).position(|(a, b)| a != b);
    let until = at.map(|at| got[at..].iter().zip(&wanted[at..]).position(|(a, b)| a == b));
    assert!(got.len() == wanted.len() && at.is_none(), "{what}: {} of {} bytes, others from {at:?} on for {until:?}", got.len(), wanted.len());
}

fn range_of(head: &str) -> Option<(usize, usize)> {
    let line = head.lines().find(|l| l.to_ascii_lowercase().starts_with("range: bytes="))?;
    let (first, last) = line.split('=').nth(1)?.split_once('-')?;
    Some((first.parse().ok()?, last.trim().parse().ok()?))
}

/// The answer of a server that knows ranges.
fn piece(head: &str, file: &[u8], fields: &str) -> Step {
    let fields = format!("cache-control: max-age=600\r\n{fields}");
    let Some((first, last)) = range_of(head) else { return answer("200 OK", &fields, file) };
    if first >= file.len() {
        return answer("416 Range Not Satisfiable", &format!("content-range: bytes */{}\r\n", file.len()), b"");
    }
    let last = last.min(file.len() - 1);
    answer("206 Partial Content", &format!("{fields}content-range: bytes {first}-{last}/{}\r\n", file.len()), &file[first..=last])
}

fn server() -> Origin {
    let file = film(0);
    origin(move |head, _| vec![piece(head, &file, "etag: \"v0\"\r\ncontent-type: video/mp4\r\n")])
}

fn ranges(b: &Origin) -> Vec<(usize, usize)> {
    b.seen.borrow().iter().map(|head| range_of(head).unwrap_or((0, usize::MAX))).collect()
}

#[test]
fn only_the_pieces_that_are_asked_for_are_fetched() {
    let place = Place::new("seek");
    rt::block_on(async {
        let b = server();
        let svc = place.start(b.addr, "");
        let (one, two, at) = (front_of(&svc, 0), front_of(&svc, 1), place.asker());
        client(move || {
            let file = film(0);
            for (p, cache) in [(one, "MISS"), (two, "HIT")] {
                // In the middle of one piece; over the end of one; up to the end; the last bytes.
                for (range, first, last) in [("5000000-5000099", 5_000_000, 5_000_099), ("8388000-8389000", 8_388_000, 8_389_000), ("10800000-", 10_800_000, LEN - 1), ("-1000", LEN - 1000, LEN - 1)] {
                    let r = at.part(p, "/film", range);
                    assert_eq!((r.status, r.header("content-range")), (206, Some(format!("bytes {first}-{last}/{LEN}"))), "{range}: {}", r.head);
                    assert!(r.body == file[first..=last], "{range}");
                    assert_eq!((r.header("etag").as_deref(), r.header("content-type").as_deref()), (Some("\"v0\""), Some("video/mp4")));
                    if range != "-1000" || cache == "HIT" {
                        assert_eq!(r.header("x-cache").as_deref(), Some(cache), "{range}");
                    }
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        })
        .await;
        let mut asked = ranges(&b);
        asked.sort_unstable();
        // The one that lies in the 5th, the 8th and the 9th, the 11th, and the 1st one tells how long the file is.
        let of = |n: usize| (n * MB, (n + 1) * MB - 1);
        assert_eq!(asked, [of(0), of(4), of(7), of(8), of(10)]);
        place.stored(5).await;
        // The next process has them as well.
        let (p, at) = (front(&place.start(b.addr, ""), None), place.asker());
        place.stored(5).await;
        client(move || assert_eq!(at.part(p, "/film", "5000000-5000099").header("x-cache").as_deref(), Some("HIT"))).await;
        assert_eq!(b.asked(), 5);
    });
}

/// A player asks for all from some point on, and has it as it plays; others watch the same at that time.
#[test]
fn a_long_part_is_made_of_many_pieces_for_all_at_once() {
    let place = Place::new("play");
    rt::block_on(async {
        let b = server();
        let svc = place.start(b.addr, "");
        let (ports, at) = ([front_of(&svc, 0), front_of(&svc, 1)], place.asker());
        client(move || {
            let file = Arc::new(film(0));
            let all: Vec<_> = (0..30usize)
                .map(|i| {
                    let (at, file) = (at.clone(), file.clone());
                    std::thread::spawn(move || {
                        let from = [0, 3 * MB + 7][i % 2];
                        let r = at.part(ports[i % 2], "/film", &format!("{from}-"));
                        // (From the first byte to the last is all of it.)
                        assert_eq!(r.status, if from == 0 { 200 } else { 206 });
                        same(&r.body, &file[from..], &i.to_string());
                    })
                })
                .collect();
            all.into_iter().for_each(|one| one.join().unwrap());
            // All of it is here now, also for who wants the whole.
            let r = at.get(ports[0], "/film", "");
            assert_eq!((r.status, r.header("content-range"), r.header("content-length")), (200, None, Some(LEN.to_string())));
            assert!(r.body == *file && r.header("x-cache").as_deref() == Some("HIT"), "{}", r.head);
            let r = at.get(ports[0], "/film", "Range: bytes=0-9\r\nIf-None-Match: \"v0\"\r\n");
            assert_eq!((r.status, r.body.len()), (304, 0));
            let r = at.get(ports[0], "/film", "Range: bytes=0-9\r\nIf-Range: \"other\"\r\n");
            assert!(r.status == 200 && r.body == *file);
            assert_eq!(at.part(ports[0], "/film", &format!("{LEN}-")).status, 416);
        })
        .await;
        // (That one is behind the last piece that there is.)
        assert_eq!(b.asked(), 11, "{:?}", ranges(&b));
    });
}

/// Who leaves has had fetched what he has seen, and a little more.
#[test]
fn who_leaves_in_the_middle_fetches_no_more() {
    let place = Place::new("leave");
    rt::block_on(async {
        let b = server();
        let (p, at) = (front(&place.start(b.addr, ""), None), place.asker());
        client(move || {
            use std::io::{Read, Write};
            let mut s = connect(p);
            s.write_all(format!("GET /film HTTP/1.1\r\nHost: {}\r\nRange: bytes=0-\r\n\r\n", at.0).as_bytes()).unwrap();
            s.read_exact(&mut vec![0; 100_000]).unwrap();
            std::thread::sleep(Duration::from_millis(500));
            drop(s);
            std::thread::sleep(Duration::from_millis(300));
        })
        .await;
        assert!(b.asked() <= 8, "what fits into the buffers of the system, and one more: {:?}", ranges(&b));
    });
}

/// The file changes while it is being read. Nobody gets the half of one and the half of another.
#[test]
fn pieces_of_two_versions_are_not_mixed() {
    let place = Place::new("changes");
    rt::block_on(async {
        for fields in [&["etag: \"v0\"\r\n", "etag: \"v1\"\r\n"], &["last-modified: Tue, 14 Nov 2023 00:00:00 GMT\r\n", "last-modified: Tue, 14 Nov 2023 00:00:01 GMT\r\n"]] {
            let version = Rc::new(Cell::new(0));
            let (now, files) = (version.clone(), [film(0), film(1)]);
            let b = origin(move |head, _| vec![piece(head, &files[now.get()], fields[now.get()])]);
            let (p, at) = (front(&place.start(b.addr, ""), None), place.asker());
            let path = if fields[0].starts_with("etag") { "/etag" } else { "/time" };
            let ask = at.clone();
            client(move || assert!(ask.part(p, path, "0-100").body == film(0)[..=100])).await;
            version.set(1);
            let ask = at.clone();
            client(move || {
                use std::io::{Read, Write};
                let mut s = connect(p);
                s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {}\r\nRange: bytes=0-3000000\r\n\r\n", ask.0).as_bytes()).unwrap();
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got);
                let body = &got[got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..];
                assert!(body.len() <= MB && film(0).starts_with(body), "{} bytes of the old one, and the connection ends", body.len());
                // The next one gets the new version, all of it.
                let r = ask.part(p, path, "0-3000000");
                assert!(r.status == 206 && r.body == film(1)[..=3_000_000], "{}", r.head);
            })
            .await;
        }
    });
}

/// What the server does not have in pieces is sent as it is, and kept as a whole if it may be.
#[test]
fn a_server_that_knows_no_ranges() {
    let place = Place::new("whole");
    rt::block_on(async {
        // (Short enough for the disk to keep up with a server on the same machine.)
        let file = film(0)[..3 * MB].to_vec();
        let b = origin(move |head, _| match head.split(' ').nth(1).unwrap() {
            "/film" => vec![answer("200 OK", "cache-control: max-age=600\r\netag: \"v0\"\r\n", &file)],
            "/private" => vec![piece(head, &file, "cache-control: private\r\netag: \"v0\"\r\n")],
            // It does not say of which version its pieces are.
            "/nameless" => vec![piece(head, &file, "")],
            "/other" => vec![answer("206 Partial Content", "cache-control: max-age=600\r\netag: \"v0\"\r\ncontent-range: bytes 5-9/100\r\n", b"abcde")],
            _ => vec![answer("404 Not Found", "", b"no such film")],
        });
        let (p, at) = (front(&place.start(b.addr, ", valid: { 404: 10m }"), None), place.asker());
        client(move || {
            let file = film(0)[..3 * MB].to_vec();
            let r = at.part(p, "/film", "2000000-2000009");
            same(&r.body, &file, "/film");
            assert_eq!(r.status, 200);
            std::thread::sleep(Duration::from_millis(500));
            let r = at.part(p, "/film", "2000000-2000009");
            assert_eq!((r.status, r.header("x-cache").as_deref()), (206, Some("HIT")), "{}", r.head);
            same(&r.body, &file[2_000_000..2_000_010], "/film");
            for path in ["/private", "/nameless"] {
                for _ in 0..2 {
                    let r = at.part(p, path, "2000000-2000009");
                    assert_eq!((r.status, r.header("x-cache").as_deref()), (206, Some("MISS")), "{path}: {}", r.head);
                    same(&r.body, &file[2_000_000..2_000_010], path);
                }
            }
            // He gets what the server says to him.
            assert_eq!(at.part(p, "/other", "2000000-2000009").header("content-range").as_deref(), Some("bytes 5-9/100"));
            let r = at.part(p, "/none", "2000000-2000009");
            assert_eq!((r.status, r.body.as_slice()), (404, &b"no such film"[..]));
            assert_eq!(at.part(p, "/none", "0-9").header("x-cache").as_deref(), Some("HIT"));
            assert_eq!(at.get(p, "/none", "").header("x-cache").as_deref(), Some("HIT"));
        })
        .await;
        assert_eq!((b.asked_for("/film"), b.asked_for("/none")), (1, 1));
        // First for a piece, then for what the client wants.
        let of: Vec<_> = b.seen.borrow().iter().filter(|head| head.starts_with("GET /private")).map(|head| range_of(head).unwrap()).collect();
        assert_eq!(of, [(MB, 2 * MB - 1), (2_000_000, 2_000_009), (2_000_000, 2_000_009)]);
    });
}

/// A piece that is not fresh any more is renewed like every other answer, and stands in for the server if that is away.
#[test]
fn old_pieces_are_renewed_or_given() {
    let place = Place::new("old");
    rt::block_on(async {
        let away = Rc::new(Cell::new(false));
        let (is_away, file) = (away.clone(), film(0));
        let b = origin(move |head, _| {
            if is_away.get() {
                return vec![answer("503 Bad", "", b"trouble")];
            }
            if head.contains("if-none-match: \"v0\"") {
                return vec![Step::Send(b"HTTP/1.1 304 Not Modified\r\ncache-control: max-age=1\r\netag: \"v0\"\r\n\r\n".to_vec())];
            }
            let Step::Send(bytes) = piece(head, &file, "etag: \"v0\"\r\n") else { unreachable!() };
            let at = bytes.windows(11).position(|w| w == b"max-age=600").unwrap();
            vec![Step::Send([&bytes[..at], b"max-age=1", &bytes[at + 11..]].concat())]
        });
        let (p, at) = (front(&place.start(b.addr, ", stale: { if_error: 1h }"), None), place.asker());
        let ask = move |cache: &'static str| {
            let at = at.clone();
            client(move || {
                let r = at.part(p, "/film", "1000000-3000000");
                assert!(r.status == 206 && r.body == film(0)[1_000_000..=3_000_000], "{}", r.head);
                assert_eq!(r.header("x-cache").as_deref(), Some(cache));
            })
        };
        ask("MISS").await;
        place.stored(3).await;
        rt::sleep(Duration::from_millis(1100)).await;
        ask("REVALIDATED").await;
        assert_eq!(b.asked(), 6);
        rt::sleep(Duration::from_millis(1100)).await;
        away.set(true);
        ask("STALE").await;
    });
}

/// A change of the file that we hear of is one of all its pieces.
#[test]
fn a_change_is_of_all_pieces() {
    let place = Place::new("purge");
    rt::block_on(async {
        let b = server();
        let (p, at) = (front(&place.start(b.addr, ""), None), place.asker());
        let ask = at.clone();
        client(move || assert_eq!(ask.part(p, "/film", "0-3000000").body.len(), 3_000_001)).await;
        place.stored(3).await;
        client(move || {
            let r = one(p, format!("DELETE /film HTTP/1.1\r\nHost: {}\r\n\r\n", at.0).as_bytes()).unwrap();
            assert_eq!(r.status, 200);
            assert_eq!(at.part(p, "/film", "0-9").header("x-cache").as_deref(), Some("MISS"));
        })
        .await;
        place.stored(1).await;
    });
}
