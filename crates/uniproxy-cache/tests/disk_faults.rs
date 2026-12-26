//! A disk that is full, slow or broken, and files that are not what they were.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

use uniproxy_cache::disk::{Disk, DiskConfig};
use uniproxy_io::file::Disk as Wait;

use crate::common::on_disk::*;
use crate::common::*;

fn page(target: &'static str) -> Req {
    Req::get("a.test", target)
}

fn faulty(dir: &Temp, config: DiskConfig) -> (Disk, Arc<Faults>) {
    let faults = Arc::new(Faults::default());
    (dir.disk_of(config, Box::new(Faulty(dir.dir(), faults.clone())), HOST), faults)
}

/// Whatever is done to a file, nobody gets it. And it goes, so that the next answer has its place.
#[test]
fn a_file_that_was_damaged_shortened_or_exchanged_is_not_served() {
    let dir = Temp::new("damaged");
    let disk = dir.disk(config(20 * MB));
    // (Small enough for the memory, so that all of it is looked at. The large one is not.)
    let (small, large) = (letters(3000), letters(100_000));
    type Damage = fn(&[u8]) -> Vec<u8>;
    let cases: [(&str, Damage); 8] = [
        ("the first byte", |b| [&[b[0] ^ 1], &b[1..]].concat()),
        ("a field", |b| b.iter().map(|b| if *b == b'p' { b'q' } else { *b }).collect()),
        ("the end is missing", |b| b[..b.len() - 1].to_vec()),
        ("there is more", |b| [b, b"x"].concat()),
        ("the body is missing", |b| b[..300].to_vec()),
        ("nothing is left", |_| Vec::new()),
        ("zeroes", |b| vec![0; b.len()]),
        ("something else", |_| b"<html>".to_vec()),
    ];
    for body in [&small, &large] {
        for (what, damage) in cases {
            put_on(&disk, &page("/a"), &fresh(), body);
            let path = dir.files().remove(0);
            let time = fs::metadata(&path).unwrap().modified().unwrap();
            fs::write(&path, damage(&fs::read(&path).unwrap())).unwrap();
            // Even if it has its old time.
            fs::File::options().write(true).open(&path).unwrap().set_modified(time).unwrap();
            assert!(ask(&disk, &page("/a")).is_none(), "{what}, {} bytes", body.len());
            wait_for("the file goes", || dir.files().is_empty() && disk.stats().files == 0);
        }
    }
    // A bit of the body: of a small one that is seen in any case, of a large one by its time.
    for (body, keeps_time) in [(&small, true), (&small, false), (&large, false)] {
        put_on(&disk, &page("/a"), &fresh(), body);
        let path = dir.files().remove(0);
        let (time, mut bytes) = (fs::metadata(&path).unwrap().modified().unwrap(), fs::read(&path).unwrap());
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&path, bytes).unwrap();
        if keeps_time {
            fs::File::options().write(true).open(&path).unwrap().set_modified(time).unwrap();
        }
        assert!(ask(&disk, &page("/a")).is_none(), "{} bytes", body.len());
        wait_for("the file goes", || dir.files().is_empty());
    }
}

/// The machine may have lost its power since a file was written, and with it a part of the body.
#[test]
fn the_bodies_of_an_earlier_process_are_looked_at_once() {
    let dir = Temp::new("earlier");
    let body = letters(100_000);
    for is_damaged in [true, false] {
        let disk = dir.disk(config(20 * MB));
        put_on(&disk, &page("/a"), &fresh(), &body);
        drop(disk);
        let path = dir.files().remove(0);
        if is_damaged {
            let time = fs::metadata(&path).unwrap().modified().unwrap();
            let file = fs::File::options().write(true).open(&path).unwrap();
            std::os::unix::fs::FileExt::write_all_at(&file, &[0; 4096], 50_000).unwrap();
            file.set_modified(time).unwrap();
        }
        let disk = dir.disk(config(20 * MB));
        until(&disk, |now| now.files == 1);
        if is_damaged {
            assert!(ask(&disk, &page("/a")).is_none());
            wait_for("the file goes", || dir.files().is_empty());
            continue;
        }
        for reads_all in [true, false] {
            let found = expect_on_disk(page("/a").lookup(&cache_on(&disk), now()));
            let stored = found.question(now()).unwrap().read(Wait::Wait).unwrap().unwrap();
            assert_eq!(stored.has_body(), reads_all);
            assert!(body_of(&found.served(&stored, now())) == body);
        }
    }
}

/// A whole and good file under the name of another one: its key is inside.
#[test]
fn a_file_with_the_name_of_another_is_not_served() {
    let dir = Temp::new("exchanged");
    let disk = dir.disk(config(20 * MB));
    put_on(&disk, &page("/mine"), &fresh(), b"mine");
    let mine = dir.files().remove(0);
    put_on(&disk, &page("/yours"), &fresh(), b"yours");
    let yours = dir.files().into_iter().find(|p| *p != mine).unwrap();
    let time = fs::metadata(&mine).unwrap().modified().unwrap();
    fs::rename(&mine, &yours).unwrap();
    assert_eq!(fs::metadata(&yours).unwrap().modified().unwrap(), time);
    assert!(ask(&disk, &page("/yours")).is_none());
    assert!(ask(&disk, &page("/mine")).is_none(), "it is not there any more");
    wait_for("it goes", || dir.files().is_empty() && disk.stats().files == 0);
    // Neither by a process that finds it so.
    put_on(&disk, &page("/mine"), &fresh(), b"mine");
    fs::create_dir_all(yours.parent().unwrap()).unwrap();
    fs::rename(&mine, &yours).unwrap();
    let next = dir.disk(config(20 * MB));
    assert!(ask(&next, &page("/yours")).is_none() && ask(&next, &page("/mine")).is_none());
}

#[test]
fn a_file_that_somebody_has_removed_is_a_miss() {
    let dir = Temp::new("removed");
    let disk = dir.disk(config(MB));
    put_on(&disk, &page("/a"), &fresh(), b"x");
    fs::remove_file(&dir.files()[0]).unwrap();
    assert!(ask(&disk, &page("/a")).is_none());
    assert_eq!((disk.stats().files, disk.stats().bytes), (0, 0));
}

#[test]
fn a_full_disk_leaves_no_half_of_an_answer_and_is_tried_again() {
    let dir = Temp::new("full");
    let (disk, faults) = faulty(&dir, config(20 * MB));
    put_on(&disk, &page("/before"), &fresh(), b"before");
    faults.is_full.store(true, SeqCst);
    for (n, (target, len)) in [("/small", 2000), ("/large", 1_000_000)].into_iter().enumerate() {
        faults.left.store(1500, SeqCst);
        give(&cache_on(&disk), &page(target), &fresh(), &letters(len));
        until(&disk, |now| now.given_up == n as u64 + 1);
        assert!(ask(&disk, &page(target)).is_none());
    }
    wait_for("nothing is left of them", || dir.files().len() == 1);
    assert_eq!((disk.stats().files, disk.stats().stored), (1, 1));
    // The body is there, and the head has no room.
    faults.left.store(1_000_000, SeqCst);
    give(&cache_on(&disk), &page("/head"), &fresh(), &letters(1_000_000));
    until(&disk, |now| now.given_up == 3);
    assert!(ask(&disk, &page("/before")).is_some(), "what is there is given all the time");

    faults.is_full.store(false, SeqCst);
    faults.no_rename.store(true, SeqCst);
    give(&cache_on(&disk), &page("/name"), &fresh(), b"x");
    until(&disk, |now| now.given_up == 4);
    assert_eq!(dir.files().len(), 1);
    faults.no_rename.store(false, SeqCst);
    put_on(&disk, &page("/large"), &fresh(), &letters(1_000_000));
    assert_eq!(ask(&disk, &page("/large")).unwrap().1.len(), 1_000_000);
}

/// A loss of power may take what the system has not written yet. A short body is compared with its
/// checksum, a long one is not: it has to be on the disk before anybody can find it.
#[test]
fn a_long_answer_gets_its_name_when_the_disk_has_it() {
    let dir = Temp::new("flush");
    let (disk, faults) = faulty(&dir, config(20 * MB));
    let long = letters(3_000_000);
    put_on(&disk, &page("/short"), &fresh(), b"short");
    assert_eq!(faults.flushed.load(SeqCst), 0, "a short one costs no wait for the disk");
    faults.no_flush.store(true, SeqCst);
    give(&cache_on(&disk), &page("/long"), &fresh(), &long);
    until(&disk, |now| now.given_up == 1);
    assert!(ask(&disk, &page("/long")).is_none());
    assert_eq!((dir.files().len(), faults.flushed.load(SeqCst)), (1, 1));
    faults.no_flush.store(false, SeqCst);
    put_on(&disk, &page("/long"), &fresh(), &long);
    assert!(ask(&disk, &page("/long")).unwrap().1 == long);
    assert_eq!(faults.flushed.load(SeqCst), 2);
}

#[test]
fn nothing_is_stored_while_too_little_is_free() {
    let dir = Temp::new("min-free");
    let (disk, faults) = faulty(&dir, DiskConfig { min_free: 10 * MB, ..config(20 * MB) });
    faults.free.store(10 * MB + 100_000, SeqCst);
    put_on(&disk, &page("/a"), &fresh(), &letters(50_000));
    std::thread::sleep(Duration::from_millis(600));
    faults.free.store(10 * MB + 40_000, SeqCst);
    give(&cache_on(&disk), &page("/b"), &fresh(), &letters(50_000));
    until(&disk, |now| now.given_up == 1);
    assert!(ask(&disk, &page("/a")).is_some() && ask(&disk, &page("/b")).is_none());
    std::thread::sleep(Duration::from_millis(600));
    faults.free.store(100 * MB, SeqCst);
    put_on(&disk, &page("/b"), &fresh(), &letters(50_000));
}

/// Who writes the answer to a client does not wait for the disk, however long that takes.
#[test]
fn a_disk_that_is_stuck_holds_up_nobody() {
    let dir = Temp::new("stuck");
    let (disk, faults) = faulty(&dir, config(200 * MB));
    put_on(&disk, &page("/before"), &fresh(), &letters(9000));
    faults.stuck.store(true, SeqCst);
    let began = Instant::now();
    let c = cache_on(&disk);
    let mut writer = fresh().accept(expect_miss(page("/large").lookup(&c, now())), now()).unwrap();
    let piece = letters(100_000);
    let taken = (0..1000).take_while(|_| writer.body(&piece)).count() as u64 * 100_000;
    assert!(taken > MB && taken < 10 * MB, "some of it waits, and not all: {taken}");
    assert!(!writer.finish(now()));
    assert_eq!(disk.stats().given_up, 1);
    // Many small ones wait for their turn, as long as there is memory for it.
    let mut small = 0;
    while give(&c, &Req::get("a.test", Box::leak(format!("/{small}").into_boxed_str())), &fresh(), &piece) {
        small += 1;
    }
    assert!((300..700).contains(&small), "{small}");
    assert!(ask(&disk, &page("/before")).is_some(), "it can be read");
    assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    faults.stuck.store(false, SeqCst);
    until(&disk, |now| now.stored == 1 + small as u64);
    assert!(ask(&disk, &page("/large")).is_none());
}

#[test]
fn a_file_that_cannot_be_read_is_asked_of_the_server() {
    let dir = Temp::new("unreadable");
    let (disk, faults) = faulty(&dir, config(MB));
    put_on(&disk, &page("/a"), &fresh(), b"x");
    faults.no_read.store(true, SeqCst);
    assert!(ask(&disk, &page("/a")).is_none());
    assert_eq!(disk.stats().files, 1, "it may be good the next time");
    faults.no_read.store(false, SeqCst);
    assert!(ask(&disk, &page("/a")).is_some());
    // A disk that did not answer in time is not asked for a while.
    let found = expect_on_disk(page("/a").lookup(&cache_on(&disk), now()));
    found.is_late();
    drop(found.missed().expect("the answer of the server may be stored"));
    assert!(ask(&disk, &page("/a")).is_none());
    assert!(matches!(page("/a").lookup(&cache_on(&disk), now() + 6), uniproxy_cache::Lookup::OnDisk(_)));
}

#[test]
fn the_files_stay_within_the_size_and_those_that_are_used_stay() {
    let dir = Temp::new("size");
    let size = 400 * KB;
    let disk = dir.disk(config(size));
    let targets: Vec<&'static str> = (0..60).map(|i| &*Box::leak(format!("/{i}").into_boxed_str())).collect();
    for target in &targets {
        put_on(&disk, &page(target), &fresh(), &letters(30_000));
        assert!(ask(&disk, &page("/0")).is_some(), "{target}");
        assert!(disk.stats().bytes <= size);
    }
    let taken = || dir.files().iter().map(|f| fs::metadata(f).unwrap().blocks() * 512).sum::<u64>();
    wait_for("the others go", || dir.files().len() == disk.stats().files);
    let stats = disk.stats();
    assert!(stats.files >= 8 && stats.files as u64 + stats.evicted == 60, "{stats:?}");
    assert!(taken() <= size && ask(&disk, &page("/59")).is_some() && ask(&disk, &page("/1")).is_none());
    // One that is large makes room for itself.
    put_on(&disk, &page("/large"), &fresh(), &letters(190_000));
    wait_for("the others go", || taken() <= size && dir.files().len() == disk.stats().files);

    // With less room than before, the next process takes less.
    let next = dir.disk(config(100 * KB));
    assert!(next.stats().bytes <= 100 * KB && taken() <= 100 * KB, "{:?}", next.stats());
}

/// Bounds are for the hostile: a burst of answers all at once is what a cache is there for.
#[test]
fn a_burst_of_many_answers_at_once_is_stored() {
    let dir = Temp::new("burst");
    let disk = dir.disk(config(200 * MB));
    let c = cache_on(&disk);
    let targets: Vec<&'static str> = (0..3000).map(|i| &*Box::leak(format!("/{i}").into_boxed_str())).collect();
    let mut writers: Vec<_> = targets.iter().map(|t| fresh().accept(expect_miss(page(t).lookup(&c, now())), now()).unwrap()).collect();
    let body = letters(5000);
    writers.iter_mut().for_each(|w| assert!(w.body(&body)));
    writers.into_iter().for_each(|w| assert!(w.finish(now())));
    let stats = until(&disk, |now| now.stored == 3000);
    assert_eq!((stats.given_up, stats.files), (0, 3000));
    assert!(targets.iter().all(|t| ask(&disk, &page(t)).is_some()));
}

/// Large answers come at once, and there is room for two of them: the third one is not stored, and nothing goes for it.
#[test]
fn an_answer_that_has_no_room_makes_nothing_go() {
    let dir = Temp::new("no-room");
    let disk = dir.disk(config(2 * MB));
    let small: Vec<&'static str> = (0..10).map(|i| &*Box::leak(format!("/small/{i}").into_boxed_str())).collect();
    for target in &small {
        put_on(&disk, &Req::get("a.test", target), &fresh(), &letters(9000));
    }
    let c = cache_on(&disk);
    let begin = |target| fresh().accept(expect_miss(Req::get("a.test", target).lookup(&c, now())), now()).unwrap();
    let (mut one, mut two) = (begin("/one"), begin("/two"));
    let half = letters(900 * 1024);
    assert!(one.body(&half) && two.body(&half));
    until(&disk, |now| now.bytes > 1800 * KB);
    let before = disk.stats();
    let mut three = begin("/three");
    three.body(&letters(400 * 1024));
    three.finish(now());
    until(&disk, |now| now.given_up > before.given_up);
    assert_eq!((disk.stats().files, disk.stats().evicted), (before.files, before.evicted));
    assert!(small.iter().all(|target| ask(&disk, &Req::get("a.test", target)).is_some()));
    assert!(one.finish(now()) && two.finish(now()));
    until(&disk, |now| now.stored == 12);
}
