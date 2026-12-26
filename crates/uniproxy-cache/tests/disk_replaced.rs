//! A file gets another one in its place while somebody is about to read it, or to hear of it: what is known of the new one
//! stays, and none is left that nobody knows.

use std::sync::mpsc::channel;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use uniproxy_cache::Served;
use uniproxy_cache::disk::{Disk, Host};
use uniproxy_io::file::Disk as Wait;

use crate::common::on_disk::*;
use crate::common::*;

fn page() -> Req {
    Req::get("a.test", "/a")
}

fn change(disk: &Disk) {
    page().method("POST").invalidate(&cache_on(disk));
}

/// The answer has changed, and the new one is stored.
fn replace(disk: &Disk, body: &[u8]) {
    change(disk);
    put_on(disk, &page(), &fresh(), body);
}

fn disk_with(dir: &Temp) -> (Disk, Arc<Faults>) {
    let faults = Arc::new(Faults::default());
    (dir.disk_of(config(20 * MB), Box::new(Faulty(dir.dir(), faults.clone())), HOST), faults)
}

/// Looks for the answer, and reads its file when `then` has happened. `later`: so many seconds after it has looked.
fn read_when(disk: &Disk, faults: &Faults, later: u64, then: impl FnOnce() + Send + 'static) -> Option<(Served, Vec<u8>)> {
    let c = cache_on(disk);
    let found = expect_on_disk(page().lookup(&c, now()));
    set(&faults.after_open, then);
    let stored = found.question(now() + later).unwrap().read(Wait::Wait).unwrap()?;
    let served = found.served(&stored, now());
    let body = body_of(&served);
    Some((served, body))
}

fn is_all_known(dir: &Temp, disk: &Disk) {
    wait_for("the index and the disk agree", || dir.files().len() == disk.stats().files);
    let takes: u64 = dir.files().iter().map(|path| std::os::unix::fs::MetadataExt::blocks(&path.metadata().unwrap()) * 512).sum();
    assert_eq!(disk.stats().bytes, takes);
}

#[test]
fn who_reads_an_answer_that_was_replaced_leaves_the_new_one_alone() {
    let dir = Temp::new("replaced-read");
    let (disk, faults) = disk_with(&dir);
    // One that is read with its head, and one that is not.
    for (n, old) in [letters(300), letters(200_000)].into_iter().enumerate() {
        put_on(&disk, &page(), &fresh(), &old);
        let new = letters(20_000 + n);
        let (d, body) = (disk.clone(), new.clone());
        // It was asked for before the change.
        let being_sent = read_when(&disk, &faults, 0, move || replace(&d, &body)).unwrap();
        assert!(being_sent.1 == old);
        is_all_known(&dir, &disk);
        assert!(ask(&disk, &page()).unwrap().1 == new, "whoever comes after the change gets the new one, {n}");
        is_all_known(&dir, &disk);
        drop(being_sent);
        assert!(ask(&disk, &page()).unwrap().1 == new);
        change(&disk);
        assert!(ask(&disk, &page()).is_none());
        is_all_known(&dir, &disk);
    }
}

#[test]
fn an_answer_that_is_of_no_use_goes_and_not_the_one_in_its_place() {
    let dir = Temp::new("replaced-past");
    let (disk, faults) = disk_with(&dir);
    put_on(&disk, &page(), &fresh(), b"old");
    let d = disk.clone();
    assert!(read_when(&disk, &faults, 1000, move || replace(&d, b"new")).is_none(), "it is past by then");
    assert_eq!(ask(&disk, &page()).unwrap().1, b"new");
    is_all_known(&dir, &disk);
}

/// The directory is read while answers come and go.
#[test]
fn what_the_directory_had_a_moment_ago_does_not_count() {
    let dir = Temp::new("replaced-listed");
    let (disk, faults) = disk_with(&dir);
    put_on(&disk, &page(), &fresh(), b"old");
    let (d, new) = (disk.clone(), letters(50_000));
    let body = new.clone();
    set(&faults.after_listing, move || replace(&d, &body));
    disk.look_again();
    is_all_known(&dir, &disk);
    assert!(ask(&disk, &page()).unwrap().1 == new);

    // The next process hears of the change when it has seen the old file, and has not said so yet.
    drop(disk);
    for is_replaced in [true, false] {
        let faults = Arc::new(Faults::default());
        let started = Arc::new(OnceLock::<Disk>::new());
        let (there, body) = (started.clone(), letters(9000));
        let latest = body.clone();
        set(&faults.after_listing, move || {
            wait_for("it has started", || there.get().is_some());
            let disk = there.get().unwrap();
            if is_replaced { replace(disk, &body) } else { change(disk) }
        });
        let next = Disk::start("a.test", Box::new(Faulty(dir.dir(), faults)), config(20 * MB), &memory(), HOST).unwrap();
        started.set(next.clone()).unwrap();
        until(&next, |now| !now.loading);
        is_all_known(&dir, &next);
        assert!(ask(&next, &page()).map(|(_, body)| body) == is_replaced.then_some(latest));
    }
}

/// Another process has replaced it: then its file is the one that counts here as well.
#[test]
fn a_file_of_another_process_is_known_when_it_is_met() {
    let dir = Temp::new("replaced-other");
    let ((one, faults), other) = (disk_with(&dir), dir.disk(config(20 * MB)));
    put_on(&one, &page(), &fresh(), b"of the one");
    put_on(&other, &page(), &fresh(), &letters(30_000));
    let d = other.clone();
    // And again, just when it is about to be read.
    assert!(read_when(&one, &faults, 0, move || replace(&d, &letters(60_000))).unwrap().1 == letters(30_000));
    assert!(ask(&one, &page()).unwrap().1 == letters(60_000));
    is_all_known(&dir, &one);
    replace(&other, &letters(90_000));
    let d = other.clone();
    set(&faults.after_listing, move || replace(&d, &letters(120_000)));
    one.look_again();
    is_all_known(&dir, &one);
    assert!(ask(&one, &page()).unwrap().1 == letters(120_000));
}

/// Another process puts two files in the place of the old one, one after the other, before that is removed here. On
/// Linux the second one gets the number that the old one had, as soon as nobody has that open any more.
#[test]
fn a_new_file_with_the_number_of_the_old_one_stays() {
    let dir = Temp::new("replaced-number");
    let ((one, faults), other) = (disk_with(&dir), dir.disk(config(20 * MB)));
    for n in 0..20 {
        let len = 5000 + 100 * n;
        replace(&one, &letters(len));
        let (d, is_read) = (other.clone(), n % 2 == 0);
        let (told, done) = channel();
        // (One of the same length, if the file was open here when it was seen to be past.)
        let latest = letters(if is_read { len } else { len + 1 });
        let body = latest.clone();
        set(&faults.before_stat, move || {
            replace(&d, &letters(len));
            replace(&d, &body);
            told.send(()).unwrap();
        });
        if is_read {
            assert!(read_when(&one, &faults, 1000, || ()).is_none(), "it is past by then");
        } else {
            page().lookup(&cache_on(&one), now() + 1000);
        }
        done.recv_timeout(Duration::from_secs(10)).unwrap();
        wait_for("the one has done its work", || one.stats().files == 0);
        put_on(&one, &Req::get("a.test", "/b"), &fresh(), b"after it");
        assert!(ask(&other, &page()).is_some_and(|(_, body)| body == latest), "round {n}");
        for disk in [&one, &other] {
            change(disk);
            Req::get("a.test", "/b").method("POST").invalidate(&cache_on(disk));
        }
        wait_for("all is gone", || dir.files().is_empty());
    }
}

/// The directory has a file that is past. It is removed by the one thread while another one stores the next answer.
#[test]
fn what_is_stored_while_the_old_file_is_removed_is_there() {
    let dir = Temp::new("replaced-between");
    put_on(&dir.disk(config(20 * MB)), &page(), &fresh(), b"old");
    let faults = Arc::new(Faults::default());
    let started = Arc::new(OnceLock::<Disk>::new());
    let there = started.clone();
    set(&faults.after_stat, move || {
        wait_for("it has started", || there.get().is_some());
        let (told, done) = channel();
        std::thread::spawn(move || {
            put_on(there.get().unwrap(), &page(), &fresh(), b"new");
            told.send(())
        });
        // (It has to wait for this one, or would be done long before.)
        let _ = done.recv_timeout(Duration::from_millis(200));
    });
    let late = Host { now: || now() + 1000, ..HOST };
    let disk = Disk::start("a.test", Box::new(Faulty(dir.dir(), faults)), config(20 * MB), &memory(), late).unwrap();
    started.set(disk.clone()).unwrap();
    until(&disk, |now| !now.loading && now.stored == 1);
    assert!(ask(&disk, &page()).is_some_and(|(_, body)| body == b"new"));
    is_all_known(&dir, &disk);
}
