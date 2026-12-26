//! The cache on the disk: what gets there, what comes back, and by which rules.

use std::io::ErrorKind;

use uniproxy_cache::{Lookup, StoreTicket};
use uniproxy_io::file::Disk as Wait;

use crate::common::on_disk::*;
use crate::common::*;

fn page(target: &'static str) -> Req {
    Req::get("a.test", target)
}

fn value(served: &uniproxy_cache::Served, name: &str) -> Option<String> {
    header(&served.head, name).map(|v| String::from_utf8(v.to_vec()).unwrap())
}

#[test]
fn an_answer_is_there_after_a_restart_and_comes_to_the_memory_when_it_is_small() {
    let dir = Temp::new("restart");
    let disk = dir.disk(config(MB));
    put_on(&disk, &page("/a"), &fresh().h("etag", "\"1\""), b"hello");
    drop(disk);

    let disk = dir.disk(config(MB));
    assert_eq!((disk.stats().files, disk.stats().stored), (1, 0));
    let c = cache_on(&disk);
    let (served, body) = ask_of(&c, &page("/a")).unwrap();
    assert_eq!((served.head.status, body.as_slice()), (200, &b"hello"[..]));
    for (name, wanted) in [("content-type", "text/plain"), ("etag", "\"1\""), ("cache-control", "max-age=600"), ("content-length", "5")] {
        assert_eq!(value(&served, name).as_deref(), Some(wanted), "{name}");
    }
    assert!(value(&served, "age").is_some());
    assert!(served.file.is_none());
    // The memory has it from now on.
    assert_eq!(expect_hit(page("/a").lookup(&c, now())).body.as_deref(), Some(&b"hello"[..]));
    assert!(ask(&disk, &page("/b")).is_none());
    let stats = disk.stats();
    assert_eq!((stats.hits, stats.misses), (1, 1));
}

#[test]
fn an_answer_that_is_too_large_for_the_memory_is_on_the_disk_alone() {
    let dir = Temp::new("large");
    let disk = dir.disk(config(8 * MB));
    let body = letters(3_000_000);
    put_on(&disk, &page("/large"), &fresh(), &body);
    let c = cache_on(&disk);
    for _ in 0..2 {
        let (served, got) = ask_of(&c, &page("/large")).unwrap();
        assert!(got == body && served.head.body.is_none());
        assert_eq!(value(&served, "content-length").as_deref(), Some("3000000"));
    }
    assert_eq!(c.stats().entries, 0);
    // Not everything has a place.
    assert!(!give(&c, &page("/huge"), &fresh(), &letters(4 * MB as usize)), "more than max_object, with its head");
    let told = fresh().h("content-length", (4 * MB).to_string());
    assert!(told.accept(expect_miss(page("/told").lookup(&c, now())), now()).is_none());
    wait_for("the half of it goes", || dir.files().len() == 1);
    assert_eq!(disk.stats().given_up, 0, "that is not the fault of the disk");
}

#[test]
fn every_coding_has_a_file_of_its_own_and_nobody_gets_another_one() {
    let dir = Temp::new("vary");
    let disk = dir.disk(config(MB));
    let varies = fresh().h("vary", "Accept-Encoding");
    for coding in ["gzip", "br"] {
        put_on(&disk, &page("/a").h("accept-encoding", coding), &varies, coding.as_bytes());
    }
    for disk in [disk.clone(), dir.disk(config(MB))] {
        assert_eq!(ask(&disk, &page("/a").h("accept-encoding", "gzip")).unwrap().1, b"gzip");
        assert_eq!(ask(&disk, &page("/a").h("accept-encoding", "br;q=1.0")).unwrap().1, b"br");
        for other in [page("/a"), page("/a").h("accept-encoding", "gzip, br"), page("/a").h("accept-encoding", "br;q=0")] {
            assert!(ask(&disk, &other).is_none(), "{other:?}");
        }
    }
    // Now it is the same for all: the codings are gone.
    put_on(&disk, &page("/a"), &fresh(), b"plain");
    assert_eq!(ask(&disk, &page("/a").h("accept-encoding", "gzip")).unwrap().1, b"plain");
    wait_for("their files go", || dir.files().len() == 1);
}

#[test]
fn a_file_is_for_its_scheme_host_target_and_scope() {
    let dir = Temp::new("key");
    let disk = dir.disk(config(MB));
    put_on(&disk, &page("/a").scope("s"), &fresh(), b"mine");
    assert!(ask(&disk, &page("/a").scope("s")).is_some() && ask(&disk, &Req::get("A.test", "/a").scope("s")).is_some());
    for other in [page("/a"), page("/a?").scope("s"), page("/A").scope("s"), page("/a").scope("s").scheme("https"), Req::get("b.test", "/a").scope("s")] {
        assert!(ask(&disk, &other).is_none(), "{other:?}");
    }
}

/// What a login protects never gets to the disk, even if the server lets every cache keep it.
#[test]
fn nothing_that_is_asked_for_with_credentials_gets_to_the_disk() {
    let dir = Temp::new("personal");
    let disk = dir.disk(config(MB));
    let c = cache_on(&disk);
    let mine = || page("/a").h("authorization", "Basic eDp5");
    assert!(give(&c, &mine(), &fresh().h("cache-control", "public"), b"secret"), "the memory keeps it, as before");
    let large = letters(100_000);
    assert!(!give(&c, &page("/large").h("authorization", "Basic eDp5"), &fresh().h("cache-control", "public"), &large), "there is no place for it");
    // Nor what no cache may keep.
    for (n, resp) in [fresh().h("set-cookie", "a=b"), fresh().h("cache-control", "private"), fresh().h("cache-control", "no-store"), Resp::status(404).h("cache-control", "max-age=9")].iter().enumerate() {
        let target = ["/0", "/1", "/2", "/3"][n];
        assert!(!give(&c, &page(target), resp, &large), "{resp:?}");
    }
    put_on(&disk, &page("/public"), &fresh(), b"all may see it");
    assert_eq!(dir.files().len(), 1);
    assert!(matches!(mine().lookup(&cache_on(&disk), now()), Lookup::Miss(_)));
    assert!(matches!(page("/public").h("authorization", "Basic eDp5").lookup(&cache_on(&disk), now()), Lookup::Miss(_)), "nor is it given from there");
}

#[test]
fn an_answer_that_was_cut_leaves_nothing() {
    let dir = Temp::new("cut");
    let disk = dir.disk(config(20 * MB));
    let c = cache_on(&disk);
    let begin = |target, resp: &Resp| resp.accept(expect_miss(page(target).lookup(&c, now())), now()).unwrap();
    let mut cut = begin("/cut", &fresh());
    assert!(cut.body(&letters(1_000_000)));
    wait_for("it is being written", || !dir.files().is_empty());
    assert!(dir.files()[0].to_str().unwrap().ends_with(".tmp"));
    drop(cut);
    // The server promised more, or less.
    let told = fresh().h("content-length", "500000");
    let mut short = begin("/short", &told);
    assert!(short.body(&letters(499_999)) && !short.finish(now()));
    let mut long = begin("/long", &told);
    assert!(long.body(&letters(400_000)) && !long.body(&letters(100_001)));
    drop(long);
    wait_for("nothing is left of it", || dir.files().is_empty() && disk.stats().bytes == 0);
    assert_eq!((disk.stats().files, disk.stats().stored), (0, 0));
    put_on(&disk, &page("/cut"), &fresh(), b"whole");
    assert_eq!(ask(&disk, &page("/cut")).unwrap().1, b"whole");
}

#[test]
fn an_answer_is_given_until_it_is_old() {
    let dir = Temp::new("old");
    let disk = dir.disk(config(MB));
    put_on(&disk, &page("/a"), &fresh(), b"x");
    let on_disk = |at| matches!(page("/a").lookup(&cache_on(&disk), at), Lookup::OnDisk(_));
    let began = now();
    assert!(on_disk(began + 590));
    assert!(!on_disk(began + 601));
    wait_for("the file goes when it is met", || dir.files().is_empty());

    // The next process may not take what is old by then.
    put_on(&disk, &page("/a"), &fresh(), b"x");
    let later = uniproxy_cache::disk::Host { now: || now() + 700, ..HOST };
    let next = dir.disk_of(config(MB), Box::new(dir.dir()), later);
    assert_eq!((next.stats().files, dir.files().len()), (0, 0));

    // Nor may the configuration allow less than before.
    put_on(&disk, &page("/b"), &fresh(), b"x");
    let less = uniproxy_cache::CacheConfig { max_age: 1, ..memory() };
    let strict = uniproxy_cache::disk::Disk::start("a.test", Box::new(dir.dir()), config(MB), &less, HOST).unwrap();
    until(&strict, |now| !now.loading);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(ask(&strict, &page("/b")).is_none());
}

#[test]
fn conditions_ranges_and_head() {
    let dir = Temp::new("asks");
    let disk = dir.disk(config(MB));
    let body = letters(50_000);
    let modified = date(now() - 1000);
    let resp = fresh().h("etag", "\"v1\"").h("last-modified", modified.clone());
    put_on(&disk, &page("/a"), &resp, &body);
    let get = |fields: &[(&'static str, &str)]| {
        let req = fields.iter().fold(page("/a"), |req, (n, v)| req.h(n, *v));
        let (served, body) = ask(&disk, &req).unwrap();
        (served.head.status, body, value(&served, "content-range"), value(&served, "content-length"))
    };
    let range = |from: usize, to: usize| (206, body[from..=to].to_vec(), Some(format!("bytes {from}-{to}/50000")), Some((to - from + 1).to_string()));
    let whole = (200, body.clone(), None, Some("50000".to_owned()));
    let current = (304, Vec::new(), None, None);

    assert_eq!(get(&[("if-none-match", "\"v1\"")]), current);
    assert_eq!(get(&[("if-none-match", "\"v0\"")]), whole);
    assert_eq!(get(&[("if-modified-since", &modified)]), current);
    assert_eq!(get(&[("if-none-match", "\"v1\""), ("range", "bytes=0-9")]), current, "the condition comes first");

    assert_eq!(get(&[("range", "bytes=0-9")]), range(0, 9));
    assert_eq!(get(&[("range", "bytes=49990-")]), range(49_990, 49_999));
    assert_eq!(get(&[("range", "bytes=-5")]), range(49_995, 49_999));
    assert_eq!(get(&[("range", "bytes=100-99999999")]), range(100, 49_999));
    assert_eq!(get(&[("range", "bytes=50000-")]), (416, Vec::new(), Some("bytes */50000".to_owned()), Some("0".to_owned())));
    for all in ["bytes=0-", "bytes=0-1,5-6", "bytes=9-1", "lines=1-2", "bytes=x"] {
        assert_eq!(get(&[("range", all)]), whole, "{all}");
    }
    for (given, fits) in [("\"v1\"", true), (modified.as_str(), true), ("\"v0\"", false), ("W/\"v1\"", false), ("Sun, 06 Nov 1994 08:49:37 GMT", false)] {
        assert_eq!(get(&[("range", "bytes=0-9"), ("if-range", given)]), if fits { range(0, 9) } else { whole.clone() }, "{given}");
    }

    let head = page("/a").method("HEAD").h("range", "bytes=0-9");
    let (served, none) = ask(&disk, &head).unwrap();
    assert_eq!((served.head.status, value(&served, "content-length").as_deref(), none.len()), (200, Some("50000"), 0));
    assert!(matches!(page("/none").method("HEAD").lookup(&cache_on(&disk), now()), Lookup::Bypass));
    let fields: Vec<_> = ["accept-ranges", "etag", "last-modified"].map(|n| value(&served, n)).into_iter().collect();
    assert_eq!(fields, [Some("bytes".to_owned()), Some("\"v1\"".to_owned()), Some(modified)]);
}

/// A client that wants a new one gets it, and so does everybody after it.
#[test]
fn a_new_answer_takes_the_place_of_the_old_one() {
    let dir = Temp::new("replace");
    let disk = dir.disk(config(MB));
    put_on(&disk, &page("/a"), &fresh(), &letters(9000));
    let (old, _) = ask(&disk, &page("/a")).unwrap();
    let ticket: StoreTicket = expect_miss(page("/a").h("cache-control", "no-cache").lookup(&cache_on(&disk), now()));
    let before = disk.stats().stored;
    assert!(store(ticket, &fresh(), b"new", now()));
    until(&disk, |now| now.stored > before);
    assert_eq!(ask(&disk, &page("/a")).unwrap().1, b"new");
    assert_eq!((disk.stats().files, dir.files().len()), (1, 1));
    assert_eq!(body_of(&old), letters(9000), "who has begun with the old one gets it to its end");
}

#[test]
fn a_change_removes_the_files_of_the_resource_and_what_is_on_its_way() {
    let dir = Temp::new("changed");
    let disk = dir.disk(config(20 * MB));
    let varies = fresh().h("vary", "Accept-Encoding");
    for scope in ["s", "t"] {
        put_on(&disk, &page("/a").scope(scope).h("accept-encoding", "br"), &varies, b"x");
    }
    put_on(&disk, &page("/b"), &fresh(), b"stays");
    let c = cache_on(&disk);
    let mut late = fresh().accept(expect_miss(page("/a").lookup(&c, now())), now()).unwrap();
    assert!(late.body(&letters(1_000_000)));
    page("/a").method("POST").invalidate(&cache_on(&disk));
    for scope in ["s", "t"] {
        assert!(ask(&disk, &page("/a").scope(scope).h("accept-encoding", "br")).is_none(), "{scope}");
    }
    let _ = late.finish(now());
    wait_for("only one file is left", || dir.files().len() == 1);
    assert_eq!(ask(&disk, &page("/b")).unwrap().1, b"stays");
    assert!(ask(&disk, &page("/a")).is_none());
    // And after a restart it does not come back.
    assert_eq!(dir.disk(config(20 * MB)).stats().files, 1);
}

#[test]
fn clear_forgets_all_and_leaves_what_is_not_ours() {
    let dir = Temp::new("clear");
    let disk = dir.disk(config(20 * MB));
    for target in ["/1", "/2", "/3", "/4", "/5"] {
        put_on(&disk, &page(target), &fresh(), &letters(5000));
    }
    let c = cache_on(&disk);
    let mut late = fresh().accept(expect_miss(page("/late").lookup(&c, now())), now()).unwrap();
    assert!(late.body(&letters(1_000_000)));
    let other = dir.files()[0].parent().unwrap().join("notes.txt");
    std::fs::write(&other, "of the operator").unwrap();
    let (_, open) = ask(&disk, &page("/1")).unwrap();
    assert_eq!(disk.clear().0, 5);
    assert!(ask(&disk, &page("/1")).is_none(), "at once");
    let _ = late.finish(now());
    wait_for("the files go", || dir.files().len() == 1);
    assert!(dir.files()[0].ends_with("notes.txt"));
    assert_eq!(open, letters(5000));
    until(&disk, |now| (now.files, now.bytes) == (0, 0));
    put_on(&disk, &page("/1"), &fresh(), b"again");
    assert_eq!(ask(&disk, &page("/1")).unwrap().1, b"again");
    assert_eq!(disk.stats().given_up, 0);
}

#[test]
fn the_bodies_of_large_files_are_not_read_by_a_thread_that_must_not_wait() {
    let dir = Temp::new("never");
    let disk = dir.disk(config(MB));
    put_on(&disk, &page("/a"), &fresh(), b"x");
    let found = expect_on_disk(page("/a").lookup(&cache_on(&disk), now()));
    // It is in the memory of the kernel now; a system that cannot tell says so every time.
    match found.question(now()).unwrap().read(Wait::Never) {
        Ok(stored) => assert!(stored.is_some()),
        Err(e) => assert_eq!(e.kind(), ErrorKind::WouldBlock),
    }
    assert_eq!(disk.stats().files, 1);
}
