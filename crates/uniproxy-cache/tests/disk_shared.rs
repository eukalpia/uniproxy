//! Several threads, and at a reload several processes, with one directory.

use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

use uniproxy_cache::disk::Host;
use uniproxy_cache::{Cache, Lookup};

use crate::common::on_disk::*;
use crate::common::*;

fn page(target: &'static str) -> Req {
    Req::get("a.test", target)
}

#[test]
fn what_one_thread_stores_the_others_give() {
    let dir = Temp::new("threads");
    let disk = dir.disk(config(200 * MB));
    let targets: Vec<&'static str> = (0..40).map(|i| &*Box::leak(format!("/{i}").into_boxed_str())).collect();
    std::thread::scope(|threads| {
        for n in 0..4usize {
            let (disk, targets) = (disk.clone(), targets.clone());
            threads.spawn(move || {
                let c = cache_on(&disk);
                for round in 0..200usize {
                    let i = (round * 7 + n * 13) % targets.len();
                    let body = letters(1000 * i + 1);
                    match page(targets[i]).lookup(&c, now()) {
                        Lookup::Hit(r) => assert!(r.body.as_deref() == Some(&body[..])),
                        Lookup::Miss(ticket) => drop(store(*ticket, &fresh(), &body, now())),
                        Lookup::OnDisk(found) => {
                            let stored = found.open().or_else(|| found.question(now()).unwrap().read(uniproxy_io::file::Disk::Wait).unwrap());
                            if let Some(stored) = stored {
                                assert!(body_of(&found.served(&stored, now())) == body, "{i}");
                            }
                        }
                        other => panic!("{}", kind(&other)),
                    }
                    if round % 50 == 49 {
                        page(targets[n]).method("DELETE").invalidate(&c);
                    }
                }
            });
        }
    });
    let stats = disk.stats();
    assert!(stats.hits > 0 && stats.given_up == 0, "{stats:?}");
    wait_for("the index and the disk agree", || dir.files().len() == disk.stats().files);
}

/// The first who asks fetches it and stores it; the others get theirs from the server meanwhile.
#[test]
fn only_one_answer_is_stored_for_requests_at_the_same_time() {
    let dir = Temp::new("once");
    let disk = dir.disk(config(20 * MB));
    let (a, b) = (cache_on(&disk), cache_on(&disk));
    let large = letters(100_000);
    let mut first = fresh().accept(expect_miss(page("/a").lookup(&a, now())), now()).unwrap();
    let told = fresh().h("content-length", "100000");
    assert!(told.accept(expect_miss(page("/a").lookup(&b, now())), now()).is_none(), "another one is writing it");
    assert!(told.accept(expect_miss(page("/b").lookup(&b, now())), now()).is_some());
    assert!(first.body(&large) && first.finish(now()));
    until(&disk, |now| now.stored == 1);
    // Its place is free again: also after one that was given up.
    drop(told.accept(expect_miss(page("/c").lookup(&b, now())), now()).unwrap());
    wait_for("it may be stored", || told.accept(expect_miss(page("/c").lookup(&b, now())), now()).is_some());
}

#[test]
fn a_change_that_one_thread_hears_of_counts_for_all() {
    let dir = Temp::new("changes");
    let disk = dir.disk(config(20 * MB));
    let forgotten = std::sync::Arc::default();
    let cache = || Cache::on_disk(memory(), std::sync::Arc::clone(&forgotten), Some(disk.clone())).unwrap();
    let (a, b) = (cache(), cache());
    assert!(give(&a, &page("/a"), &fresh(), b"old"));
    until(&disk, |now| now.stored == 1);
    // The other thread has looked, and is about to read the file.
    let found = expect_on_disk(page("/a").lookup(&b, now()));
    let stored = found.question(now()).unwrap().read(uniproxy_io::file::Disk::Wait).unwrap().unwrap();
    page("/a").method("PUT").invalidate(&a);
    let served = found.served(&stored, now());
    assert_eq!(body_of(&served), b"old", "it was asked before the change");
    assert!(matches!(page("/a").lookup(&b, now()), Lookup::Miss(_)), "but it does not come to the memory");
    assert!(matches!(page("/a").lookup(&a, now()), Lookup::Miss(_)));
}

/// Two processes at a reload: the new one begins, and the old one still serves.
#[test]
fn an_old_and_a_new_process_use_the_directory_together() {
    static OLD_STOPS: AtomicBool = AtomicBool::new(false);
    let dir = Temp::new("reload");
    let old = dir.disk_of(config(20 * MB), Box::new(dir.dir()), Host { stopping: || OLD_STOPS.load(SeqCst), ..HOST });
    put_on(&old, &page("/a"), &fresh(), &letters(9000));
    let new = dir.disk(config(20 * MB));
    assert_eq!(ask(&new, &page("/a")).unwrap().1.len(), 9000);

    // Each stores what the other does not know: a miss, and never a wrong answer.
    put_on(&old, &page("/late"), &fresh(), b"of the old one");
    assert!(ask(&new, &page("/late")).is_none());
    put_on(&new, &page("/a2"), &fresh(), b"of the new one");
    // Both have the same: the last one counts, for both.
    put_on(&new, &page("/late"), &fresh(), b"of the new one");
    for disk in [&old, &new] {
        assert_eq!(ask(disk, &page("/late")).unwrap().1, b"of the new one");
    }

    // Neither counts a file twice, nor leaves one that nobody counts.
    new.look_again();
    old.look_again();
    for disk in [&old, &new] {
        assert_eq!((disk.stats().files, dir.files().len()), (3, 3));
    }

    // The old one is told to end. It stores nothing any more, and makes nothing go for want of room.
    put_on(&old, &page("/last"), &fresh(), b"stored just before");
    OLD_STOPS.store(true, SeqCst);
    give(&cache_on(&old), &page("/after"), &fresh(), &letters(100_000));
    assert_eq!(old.stats().given_up, 0, "that is no trouble");
    // The new one looks a second time.
    new.look_again();
    assert_eq!(ask(&new, &page("/last")).unwrap().1, b"stored just before");

    // The old one hears of a change: the file goes, whoever has stored it. Who is being sent it gets
    // the rest.
    let being_sent = ask(&new, &page("/a")).unwrap().0;
    for target in ["/a", "/a2"] {
        page(target).method("DELETE").invalidate(&cache_on(&old));
    }
    wait_for("the new one has neither", || ["/a", "/a2"].iter().all(|t| ask(&new, &page(t)).is_none()));
    assert_eq!(body_of(&being_sent), letters(9000));
    drop(old);
    assert!(ask(&new, &page("/late")).is_some() && ask(&new, &page("/last")).is_some());
}

/// However many changes there are while the disk does nothing: that they were is kept, and in a bounded
/// place.
#[test]
fn changes_while_the_disk_is_stuck_are_not_lost() {
    let dir = Temp::new("changes-stuck");
    let faults = std::sync::Arc::new(Faults::default());
    let disk = dir.disk_of(config(20 * MB), Box::new(Faulty(dir.dir(), faults.clone())), HOST);
    // Another process stores what this one does not know.
    let other = dir.disk(config(20 * MB));
    put_on(&other, &page("/theirs"), &fresh(), b"x");
    put_on(&disk, &page("/mine"), &fresh(), b"x");
    faults.stuck.store(true, SeqCst);
    assert!(give(&cache_on(&disk), &page("/last"), &fresh(), b"x"));
    let c = cache_on(&disk);
    page("/mine").method("POST").invalidate(&c);
    page("/theirs").method("POST").invalidate(&c);
    for i in 0..70_000 {
        let target: &'static str = Box::leak(format!("/{i}").into_boxed_str());
        page(target).method("POST").invalidate(&c);
    }
    assert!(ask(&disk, &page("/mine")).is_none());
    faults.stuck.store(false, SeqCst);
    wait_for("the files go", || dir.files().is_empty());
    assert_eq!(disk.stats().files, 0);
    assert!(ask(&other, &page("/theirs")).is_none());
    put_on(&disk, &page("/mine"), &fresh(), b"new");
}

/// A change before the directory is read counts for what is found there.
#[test]
fn what_has_changed_since_the_start_is_not_taken_from_before_it() {
    let dir = Temp::new("changed-early");
    let disk = dir.disk(config(20 * MB));
    for target in ["/a", "/b"] {
        put_on(&disk, &page(target), &fresh(), b"before");
    }
    let next = uniproxy_cache::disk::Disk::start("a.test", Box::new(dir.dir()), config(20 * MB), &memory(), HOST).unwrap();
    // (Whether it has been read by now or not.)
    page("/a").method("POST").invalidate(&cache_on(&next));
    until(&next, |now| !now.loading);
    assert!(ask(&next, &page("/a")).is_none() && ask(&next, &page("/b")).is_some());
    wait_for("its file goes", || dir.files().len() == 1);
}

#[test]
fn only_files_of_ours_are_removed_at_the_start() {
    let dir = Temp::new("foreign");
    let disk = dir.disk(config(20 * MB));
    put_on(&disk, &page("/a"), &fresh(), b"x");
    drop(disk);
    let ours = dir.files().remove(0);
    let (place, name) = (ours.parent().unwrap().to_owned(), ours.file_name().unwrap().to_str().unwrap().to_owned());
    let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(600);
    let write = |path: std::path::PathBuf| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = fs::File::create(path).unwrap();
        file.write_all(b"?").unwrap();
        file.set_modified(old_time).unwrap();
    };
    let foreign = ["notes.txt", "ab/notes", "ab/cd/index.html", "xy/ab/file", name.as_str(), "ab/cd/ef/x", &format!("ab/{name}")];
    foreign.iter().for_each(|name| write(dir.0.join(name)));
    write(place.join(".hidden"));
    write(place.join(format!("{name}.bak")));
    std::os::unix::fs::symlink("/etc/passwd", place.join(format!("{}0", &name[..name.len() - 1]))).unwrap();
    let left = dir.files().len();
    // These are ours: of another version, of a process that has died, in a place where nobody looks,
    // and in a directory that was given up.
    write(place.join(name.replace(".2", ".7")));
    write(place.join(format!("{name}.00000000000000aa.1.tmp")));
    write(dir.0.join("ab/cd").join(&name));
    write(dir.0.join(format!("ab.00000000000000aa.1.old/cd/{name}")));
    // One that is being written by somebody now is left to them.
    fs::write(place.join(format!("{name}.00000000000000ab.1.tmp")), "half").unwrap();
    let disk = dir.disk(config(20 * MB));
    assert_eq!(dir.files().len(), left + 1, "{:#?}", dir.files());
    assert_eq!(disk.stats().files, 1);
    assert_eq!(ask(&disk, &page("/a")).unwrap().1, b"x");
}
