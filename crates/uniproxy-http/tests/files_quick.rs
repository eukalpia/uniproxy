//! A file that is at hand goes a shorter way than others (`files::Quick`). Nobody can tell from its
//! answers.

use crate::support;

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("uniproxy-quick-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.txt"), "some text").unwrap();
        fs::write(dir.join("large.bin"), vec![7; 50_000]).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The answers to `ask`, one after the other on one connection.
fn answers(yaml: String, ask: &'static [&'static str]) -> Vec<Resp> {
    rt::block_on(async {
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            let one = |ask: &&str| {
                s.write_all(ask.as_bytes()).unwrap();
                read_resp(&mut s, &mut pending, ask.starts_with("HEAD")).unwrap()
            };
            ask.iter().map(one).collect()
        })
        .await
    })
}

fn without_date(r: &Resp) -> String {
    r.head.lines().filter(|l| !l.starts_with("date: ")).collect::<Vec<_>>().join("\n")
}

const GET: &str = "GET /a.txt HTTP/1.1\r\nHost: a.test\r\n\r\n";
const RANGE: &str = "GET /a.txt HTTP/1.1\r\nHost: a.test\r\nRange: bytes=0-3\r\n\r\n";
const HEAD: &str = "HEAD /a.txt HTTP/1.1\r\nHost: a.test\r\n\r\n";
const LAST: &str = "GET /a.txt HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n";
const LARGE: &str = "GET /large.bin HTTP/1.1\r\nHost: a.test\r\n\r\n";

#[test]
fn every_way_gives_the_same_answer() {
    let dir = Dir::new("same");
    let yaml = format!("sites:\n  a.test:\n    files: {}\n    response_headers: {{ set: {{ x-of: the site }}, remove: [last-modified] }}\n", dir.0.display());
    // The first is looked for on the disk, the second writes the head, the third takes it as it is.
    let all = answers(yaml, &[GET, GET, GET, HEAD, RANGE, LARGE, LARGE, LARGE, LAST]);
    for r in &all[..3] {
        assert_eq!((r.status, &r.body[..]), (200, &b"some text"[..]), "{}", r.head);
        assert_eq!(without_date(r), without_date(&all[0]));
        assert_eq!((r.header("x-of").as_deref(), r.header("last-modified")), (Some("the site"), None));
        assert!(r.header("date").is_some());
    }
    assert_eq!(without_date(&all[3]), without_date(&all[0]), "HEAD");
    assert_eq!(all[4].status, 206, "a range is no quick answer");
    for r in &all[5..8] {
        assert_eq!((r.status, r.body.len(), without_date(r)), (200, 50_000, without_date(&all[5])));
    }
    assert_eq!((all[8].header("connection").as_deref(), &all[8].body[..]), (Some("close"), &b"some text"[..]));
}

#[test]
fn the_date_is_that_of_the_answer() {
    let dir = Dir::new("date");
    let yaml = format!("sites:\n  a.test:\n    files: {}\n", dir.0.display());
    rt::block_on(async {
        let p = proxy(&yaml, HttpOptions::default());
        let dates = client(move || {
            [0, 0, 1100, 1100].map(|pause| {
                std::thread::sleep(Duration::from_millis(pause));
                one(p, GET.as_bytes()).unwrap().header("date").unwrap().to_string()
            })
        })
        .await;
        assert!(dates[1] != dates[2] && dates[2] != dates[3], "{dates:?}");
    });
}

/// `Date` is a field like the others: a rule may have it as it likes.
#[test]
fn a_date_of_a_rule_stays() {
    let dir = Dir::new("rule");
    let yaml = |rule: &str| format!("sites:\n  a.test:\n    files: {}\n    response_headers: {{ {rule} }}\n", dir.0.display());
    for r in answers(yaml("set: { date: never }"), &[GET, GET, GET]) {
        assert_eq!(r.head.matches("date: ").count(), 1, "{}", r.head);
        assert_eq!(r.header("date").as_deref(), Some("never"));
    }
    for r in answers(yaml("remove: [date]"), &[GET, GET, GET]) {
        assert_eq!((r.status, r.header("date")), (200, None), "{}", r.head);
    }
}

#[test]
fn it_is_counted_and_logged() {
    let dir = Dir::new("log");
    let config = format!("    files: {}\n", dir.0.display());
    let lines = log_lines("%ST %B %ts %HM %HP %b/%s", &config, 3, |p| {
        for _ in 0..3 {
            assert_eq!(one(p, GET.as_bytes()).unwrap().status, 200);
        }
    });
    assert!(lines.iter().all(|l| *l == lines[0] && l.starts_with("200 ") && l.contains(" LR GET /a.txt ")), "{lines:?}");
}
