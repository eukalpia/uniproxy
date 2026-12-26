//! What an earlier process has left on the disk, or one that serves beside this one: the directory is
//! read while the proxy serves already, a few files at a time. Only names and times are read; whether
//! a file is whole is seen when somebody asks for it.
//!
//! At a reload the old process and the new one use the directory together. A file comes there and is
//! replaced in one step, and who has it open keeps it, whatever becomes of its name: so neither can do
//! the other any harm. The old one stops storing when it is told to end; what it has stored after
//! this one has looked is found by looking a second time.

use std::sync::Weak;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use uniproxy_io::file::{Kind as FileKind, Stat};

use super::index::{Gone, Known, Meant, Which};
use super::name::{DirKind, Kind, Name, dir_kind, kind};
use super::write::blocks;
use super::{Handle, MOST_FILES, Shared};

/// So many files are looked at before a rest, so that whoever needs the disk gets it.
const AT_ONCE: usize = 200;
const REST: Duration = Duration::from_millis(5);
/// When the directory is read again, in seconds: the process before this one has been told to end long
/// ago then.
const AGAIN: u32 = 120;
/// A file under a temporary name that nobody has written to for so many seconds is nobody's.
const LEFT_ALONE: u64 = 60;

/// Reads the directory twice. Ends when the cache is not used any more.
pub(super) fn run(cache: &Weak<Handle>) {
    if !pass(cache) {
        return;
    }
    for _ in 0..AGAIN {
        std::thread::sleep(Duration::from_secs(1));
        if cache.strong_count() == 0 {
            return;
        }
    }
    if pass(cache)
        && let Some(cache) = cache.upgrade()
    {
        cache.shared.settled.store(true, Relaxed);
    }
}

/// Reads the directory once. False: it was given up, for nobody uses the cache any more.
pub(super) fn pass(cache: &Weak<Handle>) -> bool {
    let Some(shared) = cache.upgrade().map(|handle| handle.shared.clone()) else { return false };
    let is_used = || cache.strong_count() > 0;
    let mut seen = 0;
    for (a, kind) in shared.dirs("") {
        if kind == DirKind::Emptied {
            shared.empty(&a, &is_used);
            continue;
        }
        for (b, _) in shared.dirs(&a).into_iter().filter(|(_, kind)| *kind == DirKind::Ours) {
            let dir = format!("{a}/{b}");
            let mut goes_on = true;
            shared.each(&dir, &mut |file, stat| {
                seen += 1;
                if seen % AT_ONCE == 0 {
                    std::thread::sleep(REST);
                    goes_on = is_used();
                }
                shared.look_at(&dir, file, stat);
                goes_on
            });
            if !goes_on {
                return false;
            }
        }
    }
    shared.loaded.store(true, Relaxed);
    is_used()
}

impl Shared {
    fn each(&self, dir: &str, each: &mut dyn FnMut(&[u8], &Stat) -> bool) {
        match self.volume.each(dir, each) {
            // Another process may have given it up.
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => self.tell(&format!("cannot read the directory: {e}")),
            _ => {}
        }
    }

    /// The directories in `dir` that have names of ours.
    pub(super) fn dirs(&self, dir: &str) -> Vec<(String, DirKind)> {
        let mut found = Vec::new();
        self.each(dir, &mut |name, stat| {
            let kind = dir_kind(name);
            if stat.kind == FileKind::Dir && kind != DirKind::Foreign {
                found.push((String::from_utf8_lossy(name).into_owned(), kind));
            }
            true
        });
        found
    }

    /// Removes our files from a directory that was given up, and then the directory, if there is nothing
    /// else in it.
    pub(super) fn empty(&self, a: &str, is_used: &dyn Fn() -> bool) {
        for (b, _) in self.dirs(a) {
            let dir = format!("{a}/{b}");
            let mut goes_on = true;
            self.each(&dir, &mut |file, stat| {
                if stat.kind == FileKind::File && kind(file) != Kind::Foreign {
                    let _ = self.volume.remove(&format!("{dir}/{}", String::from_utf8_lossy(file)));
                }
                goes_on = is_used();
                goes_on
            });
            if !goes_on {
                return;
            }
            let _ = self.volume.remove_dir(&dir);
        }
        let _ = self.volume.remove_dir(a);
    }

    /// A file of the directory `dir`. What does not have a name of ours is left alone.
    fn look_at(&self, dir: &str, file: &[u8], stat: &Stat) {
        if stat.kind != FileKind::File {
            return;
        }
        let now = (self.host.now)();
        let modified = u64::try_from(stat.modified.secs).unwrap_or(0);
        let is_left = match kind(file) {
            Kind::Foreign => false,
            Kind::Old => true,
            Kind::Temporary(process) => process != self.process && modified.saturating_add(LEFT_ALONE) < now,
            Kind::Stored(name) if name.place.dir() == dir => return self.found(name, stat, now),
            // Nobody looks for it here.
            Kind::Stored(_) => true,
        };
        if is_left {
            let _ = self.volume.remove(&format!("{dir}/{}", String::from_utf8_lossy(file)));
        }
    }

    /// The directory had another file as `then.name` than `known`, the one that is known. That may be a newer
    /// one of this process, or an older one than another process has put there: what is there now says it.
    fn see_again(&self, then: Known, known: Which) {
        if let Ok(stat) = self.volume.stat(&then.name.path())
            && stat.kind == FileKind::File
            && (stat.inode, stat.len) != known
        {
            self.index.replaced(known, Known { inode: stat.inode, len: stat.len, takes: stat.takes.max(blocks(stat.len)), fresh_until: u64::try_from(stat.modified.secs).unwrap_or(0), ..then });
        }
    }

    fn found(&self, name: Name, stat: &Stat, now: u64) {
        // Whatever this process has been told to forget since it began is not taken from before.
        const BEFORE: u64 = 0;
        let resource = name.place.resource;
        // (The time of a file is the end of its use.)
        let kept_until = u64::try_from(stat.modified.secs).unwrap_or(0);
        let known = Known { name, inode: stat.inode, len: stat.len, takes: stat.takes.max(blocks(stat.len)), fresh_until: kept_until, keeps: 0, asked: BEFORE, checked: false };
        if let Some(which) = self.index.which(name) {
            if which != known.which() {
                self.see_again(known, which);
            }
            return;
        }
        let is_good = kept_until > now && !self.has_changed(resource, BEFORE);
        if !is_good || !self.index.found(known, &self.rules(now)) {
            // (It may be known by now: it has just been written.)
            if !self.index.has(name) {
                self.unlink(&[Gone { name, meant: Meant::Listed(*stat) }]);
            }
            return;
        }
        let mut out = Vec::new();
        self.index.shrink(self.limits.size, MOST_FILES, &mut out);
        self.evicted(&out);
        self.unlink(&self.index.remove_all(resource, |asked| self.has_changed(resource, asked)));
    }
}
