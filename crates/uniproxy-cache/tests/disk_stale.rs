//! Old answers on the disk: they are there after a restart, and are renewed without being written again.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use uniproxy_cache::disk::{Disk, Host};
use uniproxy_cache::{Cache, CacheConfig, Lookup, ResponseView, Served, Stale, StoreTicket, Use};

use crate::common::on_disk::*;
use crate::common::*;

fn page() -> Req {
    Req::get("a.test", "/a")
}

fn rules() -> CacheConfig {
    let stale = Stale { on: true, if_error: 100_000, while_revalidate: 100, most: 100_000 };
    CacheConfig { stale, keep: 200_000, ..memory() }
}

fn disk_at(dir: &Temp, rules: &CacheConfig, now: fn() -> u64) -> Disk {
    let disk = Disk::start("a.test", Box::new(dir.dir()), config(20 * MB), rules, Host { now, ..HOST }).unwrap();
    until(&disk, |now| !now.loading);
    disk
}

fn cache(disk: &Disk) -> Cache {
    Cache::on_disk(rules(), Arc::default(), Some(disk.clone())).unwrap()
}

/// (Whatever is there already.)
fn store_on(disk: &Disk, resp: &Resp, bytes: &[u8]) {
    let before = disk.stats().stored;
    assert!(give(&cache(disk), &page().h("cache-control", "no-cache"), resp, bytes));
    until(disk, |now| now.stored > before);
}

/// What there is `later` from now, read from the file: it is fresh, or it is old.
fn ask_at(disk: &Disk, later: u64) -> Option<Result<Served, StoreTicket>> {
    let at = now() + later;
    let Lookup::OnDisk(found) = page().lookup(&cache(disk), at) else { return None };
    let stored = found.open().or_else(|| found.question(at).unwrap().read(uniproxy_io::file::Disk::Wait).unwrap())?;
    Some(if found.is_fresh(&stored, at) { Ok(found.served(&stored, at)) } else { Err(found.past(stored).unwrap()) })
}

fn renew(ticket: &mut StoreTicket, fields: &[(&str, &str)], at: u64) -> bool {
    let fields: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
    ticket.renew(&ResponseView { status: 304, headers: &fields }, at, None).is_ok()
}

fn tagged() -> Resp {
    fresh().h("etag", "\"1\"")
}

/// As in memory: a long body may take longer than its answer is fresh.
#[test]
fn what_is_past_when_it_has_come_is_stored_if_it_is_of_use() {
    let dir = Temp::new("stale-slow");
    let disk = disk_at(&dir, &rules(), now);
    let bytes = letters(50_000);
    let slow = |later: u64| {
        let Lookup::Miss(ticket) = page().h("cache-control", "no-cache").lookup(&cache(&disk), now()) else { panic!("found") };
        let mut writer = tagged().accept(*ticket, now()).unwrap();
        bytes.chunks(10_000).all(|piece| writer.body(piece)) && writer.finish(now() + later)
    };
    assert!(!slow(600 + 200_000 + 10), "of no use to anybody");
    wait_for("another one may be stored", || slow(700));
    until(&disk, |now| now.stored == 1);
    let ticket = ask_at(&disk, 700).unwrap().unwrap_err();
    assert!(body_of(&ticket.serve_old(now() + 700).unwrap()) == bytes);
}

#[test]
fn an_old_answer_is_there_after_a_restart() {
    let dir = Temp::new("stale-restart");
    let bytes = letters(50_000);
    let disk = disk_at(&dir, &rules(), now);
    store_on(&disk, &tagged(), &bytes);
    drop(disk);
    // An hour later, with the server away.
    let disk = disk_at(&dir, &rules(), || now() + 3600);
    assert_eq!(disk.stats().files, 1);
    let ticket = ask_at(&disk, 3600).unwrap().unwrap_err();
    let at = now() + 3600;
    assert!(ticket.old_is_good(Use::Error, at) && !ticket.old_is_good(Use::Updating, at));
    let served = ticket.serve_old(at).unwrap();
    assert!(body_of(&served) == bytes && age_of(&served.head) >= 3600);
    assert_eq!(ticket.conditions(), [("if-none-match", &b"\"1\""[..])]);
    // Once it is of no use to anybody, it goes.
    assert!(ask_at(&disk, 600 + 200_000).is_none());
    wait_for("its file goes", || dir.files().is_empty());
}

/// The configuration may allow less than when it was stored.
#[test]
fn a_process_without_the_key_has_no_old_answers() {
    let dir = Temp::new("stale-off");
    let disk = disk_at(&dir, &rules(), now);
    store_on(&disk, &tagged(), &letters(50_000));
    drop(disk);
    let disk = disk_at(&dir, &memory(), now);
    assert!(ask_at(&disk, 0).unwrap().is_ok());
    assert!(ask_at(&disk, 601).is_none());
    drop(disk);

    // Or something else: what the operator says now counts, and what the server has said then.
    let dir = Temp::new("stale-other");
    let disk = disk_at(&dir, &rules(), now);
    store_on(&disk, &tagged(), &letters(50_000));
    drop(disk);
    let less = CacheConfig { stale: Stale { while_revalidate: 0, if_error: 1000, ..rules().stale }, ..rules() };
    let disk = disk_at(&dir, &less, now);
    let good = |how, later| ask_at(&disk, later).unwrap().unwrap_err().old_is_good(how, now() + later);
    assert!(!good(Use::Updating, 610) && good(Use::Error, 1590) && !good(Use::Error, 1610));
}

#[test]
fn a_file_is_renewed_and_not_written_again() {
    let dir = Temp::new("renew");
    let bytes = letters(100_000);
    let disk = disk_at(&dir, &rules(), now);
    store_on(&disk, &tagged(), &bytes);
    let path = dir.files().remove(0);
    let (inode, len) = (fs::metadata(&path).unwrap().ino(), fs::metadata(&path).unwrap().len());
    // One client reads it all the time.
    let slow = ask_at(&disk, 700).unwrap().unwrap_err().serve_old(now() + 700).unwrap();
    for round in 1..=5u64 {
        let later = round * 1000;
        let mut ticket = ask_at(&disk, later).unwrap().unwrap_err();
        assert!(renew(&mut ticket, &[("x-round", &round.to_string())], now() + later));
        let served = ticket.serve_old(now() + later).unwrap();
        assert!(age_of(&served.head) <= 1 && body_of(&served) == bytes);
        drop((ticket, served));
        wait_for("the file says so", || ask_at(&disk, later + 500).is_some_and(|found| found.is_ok()));
        let served = ask_at(&disk, later + 500).unwrap().unwrap();
        assert_eq!(header(&served.head, "x-round"), Some(round.to_string().as_bytes()));
        assert!(body_of(&served) == bytes, "{round}");
        let now = fs::metadata(&path).unwrap();
        assert!(now.ino() == inode && now.len() < len + 2048, "{} {len}", now.len());
    }
    assert!(body_of(&slow) == bytes && slow.file.as_ref().unwrap().0.has_same_bytes());
    assert_eq!((disk.stats().stored, disk.stats().files), (1, 1));
    let takes = disk.stats().bytes;
    // The next process knows it as well.
    drop((disk, slow));
    let disk = disk_at(&dir, &rules(), || now() + 5000);
    assert_eq!((disk.stats().files, disk.stats().bytes), (1, takes));
    assert!(ask_at(&disk, 5500).unwrap().is_ok() && ask_at(&disk, 5700).unwrap().is_err());
}

#[test]
fn what_was_renewed_is_as_well_guarded_as_before() {
    let bytes = letters(100_000);
    type Damage = fn(&mut Vec<u8>);
    let cases: [(&str, Damage); 4] = [
        ("a field of the later head", |b| {
            let at = b.windows(7).rposition(|w| w == b"x-round").unwrap();
            b[at] ^= 1;
        }),
        ("the later head is gone", |b| b.truncate(100_400)),
        ("half of it", |b| b.truncate(b.len() - 700)),
        ("there is more", |b| b.push(0)),
    ];
    for (what, damage) in cases {
        let dir = Temp::new("renew-damaged");
        let disk = disk_at(&dir, &rules(), now);
        store_on(&disk, &tagged(), &bytes);
        let mut ticket = ask_at(&disk, 700).unwrap().unwrap_err();
        assert!(renew(&mut ticket, &[("x-round", "1")], now() + 700));
        wait_for("it is renewed", || ask_at(&disk, 1000).is_some_and(|found| found.is_ok()));
        drop(ticket);
        let path = dir.files().remove(0);
        let (time, mut content) = (fs::metadata(&path).unwrap().modified().unwrap(), fs::read(&path).unwrap());
        damage(&mut content);
        fs::write(&path, content).unwrap();
        fs::File::options().write(true).open(&path).unwrap().set_modified(time).unwrap();
        assert!(ask_at(&disk, 1000).is_none(), "{what}");
        wait_for("the file goes", || dir.files().is_empty());
    }
}

/// The server speaks of the version that was asked for. By then the file may be of another one, or have gone.
#[test]
fn only_the_version_that_was_asked_for_is_renewed() {
    let dir = Temp::new("renew-other");
    let disk = disk_at(&dir, &rules(), now);
    store_on(&disk, &tagged(), &letters(50_000));
    let mut ticket = ask_at(&disk, 700).unwrap().unwrap_err();
    store_on(&disk, &fresh().h("etag", "\"2\""), &letters(60_000));
    assert!(renew(&mut ticket, &[("cache-control", "max-age=3000")], now() + 700));
    // (A job behind it: that one is done then.)
    store_on(&disk, &fresh().h("etag", "\"3\""), &letters(70_000));
    let served = ask_at(&disk, 0).unwrap().unwrap();
    assert_eq!((header(&served.head, "etag"), body_of(&served).len()), (Some(&b"\"3\""[..]), 70_000));
    assert!(ask_at(&disk, 700).unwrap().is_err(), "not fresh for 3000 seconds");

    let mut ticket = ask_at(&disk, 700).unwrap().unwrap_err();
    page().method("DELETE").invalidate(&cache(&disk));
    assert!(renew(&mut ticket, &[], now() + 700), "this thread has another memory of changes, the disk knows better");
    wait_for("nothing is left", || dir.files().is_empty());
    store_on(&disk, &tagged(), b"new");
    assert_eq!(dir.files().len(), 1);
}

/// Another process, or another thread, reads while the file gets one new head after the other.
#[test]
fn whoever_reads_meanwhile_gets_it_whole() {
    let dir = Temp::new("renew-race");
    let bytes = letters(80_000);
    let disk = disk_at(&dir, &rules(), now);
    store_on(&disk, &tagged(), &bytes);
    let other = disk_at(&dir, &rules(), now);
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|threads| {
        for disk in [&disk, &other] {
            let (done, bytes) = (&done, &bytes);
            threads.spawn(move || {
                let mut n = 0;
                while !done.load(SeqCst) || n == 0 {
                    let served = match ask_at(disk, 0) {
                        Some(Ok(served)) => served,
                        Some(Err(ticket)) => ticket.serve_old(now()).unwrap(),
                        None => panic!("it has gone after {n} times"),
                    };
                    assert!(body_of(&served) == *bytes);
                    n += 1;
                }
            });
        }
        for n in 0..300 {
            let mut ticket = ask_at(&disk, 700).unwrap().unwrap_err();
            assert!(renew(&mut ticket, &[("x-n", &n.to_string())], now()));
        }
        done.store(true, SeqCst);
    });
    assert_eq!((dir.files().len(), other.stats().files), (1, 1));
}

/// It gets a new head while the index forgets it: then it goes with that, and is not left where nobody knows it.
#[test]
fn an_answer_that_is_renewed_when_it_has_to_go_goes() {
    let dir = Temp::new("stale-forgotten");
    let faults = Arc::new(Faults::default());
    let disk = Disk::start("a.test", Box::new(Faulty(dir.dir(), faults.clone())), config(20 * MB), &rules(), HOST).unwrap();
    until(&disk, |now| !now.loading);
    store_on(&disk, &tagged(), &letters(50_000));
    let mut ticket = ask_at(&disk, 700).unwrap().unwrap_err();
    let d = disk.clone();
    set(&faults.after_open, move || assert!(ask_at(&d, 600 + 200_000 + 10).is_none(), "it is of no use to whoever asks then"));
    assert!(renew(&mut ticket, &[("cache-control", "max-age=600")], now() + 700));
    drop(ticket);
    wait_for("it goes", || dir.files().is_empty());
    assert_eq!((disk.stats().files, disk.stats().bytes), (0, 0));
}
