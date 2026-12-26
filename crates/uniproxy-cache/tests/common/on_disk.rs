//! A cache on a disk that the test can fill up, slow down and look into.

use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uniproxy_cache::disk::{Disk, DiskConfig, DiskStats, Host, Target, Volume};
use uniproxy_cache::{Cache, CacheConfig, Found, Lookup, Served};
use uniproxy_io::file::{Disk as Wait, File, OwnDir, Stat};

use super::{Req, Resp, kind};

pub const KB: u64 = 1024;
pub const MB: u64 = 1024 * KB;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

pub const HOST: Host = Host { now, stopping: || false, tell: |_| {} };

/// A directory of the test's own, removed at its end.
pub struct Temp(pub PathBuf);

impl Temp {
    pub fn new(name: &str) -> Temp {
        let top = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = top.join(format!("uniproxy-disk-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Temp(dir)
    }

    pub fn dir(&self) -> OwnDir {
        OwnDir::make(&self.0, None).unwrap();
        OwnDir::open(&self.0).unwrap()
    }

    pub fn disk(&self, config: DiskConfig) -> Disk {
        self.disk_of(config, Box::new(self.dir()), HOST)
    }

    pub fn disk_of(&self, config: DiskConfig, volume: Box<dyn Volume>, host: Host) -> Disk {
        let disk = Disk::start("a.test", volume, config, &memory(), host).unwrap();
        until(&disk, |now| !now.loading);
        disk
    }

    /// The files in it, with their paths.
    pub fn files(&self) -> Vec<PathBuf> {
        fn all(dir: &std::path::Path, to: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) { all(&entry.path(), to) } else { to.push(entry.path()) }
            }
        }
        let mut files = Vec::new();
        all(&self.0, &mut files);
        files.sort();
        files
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn config(size: u64) -> DiskConfig {
    DiskConfig { size, max_object: size / 2, min_free: 1 }
}

/// 64 KB, for objects of up to 4 KB.
pub fn memory() -> CacheConfig {
    CacheConfig { max_object_size: 4096, max_age: 3600, process_vary: true, ..CacheConfig::new(64 * 1024) }
}

pub fn cache_on(disk: &Disk) -> Cache {
    Cache::on_disk(memory(), Arc::default(), Some(disk.clone())).unwrap()
}

/// Waits until the disk is as it should be.
pub fn until(disk: &Disk, is: impl Fn(&DiskStats) -> bool) -> DiskStats {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let stats = disk.stats();
        if is(&stats) {
            return stats;
        }
        assert!(Instant::now() < end, "it did not come to that: {stats:?}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Waits until `is` holds.
pub fn wait_for(what: &str, mut is: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !is() {
        assert!(Instant::now() < end, "in vain: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Letters, so that no part of it looks like another.
pub fn letters(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 23) as u8).collect()
}

pub fn fresh() -> Resp {
    Resp::ok().h("cache-control", "max-age=600").h("content-type", "text/plain")
}

/// Lets `body` come in pieces of 10 000 bytes in answer to `req`, and waits until it is on the disk.
pub fn put_on(disk: &Disk, req: &Req, resp: &Resp, body: &[u8]) {
    let before = disk.stats().stored;
    assert!(give(&cache_on(disk), req, resp, body), "{}", req.target);
    until(disk, |now| now.stored > before);
}

/// The same without waiting. Whether it was taken.
pub fn give(c: &Cache, req: &Req, resp: &Resp, body: &[u8]) -> bool {
    let ticket = match req.lookup(c, now()) {
        Lookup::Miss(ticket) => *ticket,
        other => panic!("{}: expected Miss, got {}", req.target, kind(&other)),
    };
    let Some(mut writer) = resp.accept(ticket, now()) else { return false };
    body.chunks(10_000).all(|piece| writer.body(piece)) && writer.finish(now())
}

pub fn expect_on_disk(l: Lookup) -> Found {
    match l {
        Lookup::OnDisk(found) => *found,
        other => panic!("expected OnDisk, got {}", kind(&other)),
    }
}

/// What a client gets for `req` from a cache whose memory is empty. `None`: the server is asked.
pub fn ask(disk: &Disk, req: &Req) -> Option<(Served, Vec<u8>)> {
    ask_of(&cache_on(disk), req)
}

pub fn ask_of(c: &Cache, req: &Req) -> Option<(Served, Vec<u8>)> {
    let found = match req.lookup(c, now()) {
        Lookup::OnDisk(found) => *found,
        Lookup::Miss(_) | Lookup::Bypass => return None,
        other => panic!("{}: {}", req.target, kind(&other)),
    };
    let stored = found.open().or_else(|| found.question(now()).unwrap().read(Wait::Wait).unwrap());
    let Some(stored) = stored else {
        found.missed();
        return None;
    };
    let served = found.served(&stored, now());
    let body = body_of(&served);
    Some((served, body))
}

pub fn body_of(served: &Served) -> Vec<u8> {
    match (&served.head.body, &served.file) {
        (Some(body), None) => Rc::clone(body).to_vec(),
        (None, Some((file, from, len))) => read(file, *from, *len),
        (None, None) => Vec::new(),
        both => panic!("two bodies: {both:?}"),
    }
}

pub fn read(file: &File, from: u64, len: u64) -> Vec<u8> {
    let mut bytes = vec![0; usize::try_from(len).unwrap()];
    let mut at = 0;
    while at < bytes.len() {
        match file.read_at(&mut bytes[at..], from + at as u64, Wait::Wait).unwrap() {
            0 => panic!("the file ends at {at} of {len}"),
            n => at += n,
        }
    }
    bytes
}

/// What can go wrong with a disk.
#[derive(Default)]
pub struct Faults {
    /// Bytes that can still be written, if `is_full`.
    pub is_full: AtomicBool,
    pub left: AtomicU64,
    /// Told as free, if it is not zero.
    pub free: AtomicU64,
    /// Writing waits until this is false.
    pub stuck: AtomicBool,
    pub no_rename: AtomicBool,
    /// The disk does not get what was written.
    pub no_flush: AtomicBool,
    pub flushed: AtomicUsize,
    pub no_read: AtomicBool,
    pub created: AtomicUsize,
    /// Happens once, when a file has been opened and nobody has read it yet.
    pub after_open: Hook,
    /// Happens once, when the system has told of the files of a directory and nobody has heard it yet.
    pub after_listing: Hook,
    /// Happen once, before and after the system tells of a file by its name.
    pub before_stat: Hook,
    pub after_stat: Hook,
}

pub type Hook = Mutex<Option<Box<dyn FnOnce() + Send>>>;

pub fn set(hook: &Hook, what: impl FnOnce() + Send + 'static) {
    *hook.lock().unwrap() = Some(Box::new(what));
}

fn happens(hook: &Hook) {
    // (It is let go of before: what happens may open files itself.)
    let what = hook.lock().unwrap().take();
    if let Some(what) = what {
        what();
    }
}

pub struct Faulty(pub OwnDir, pub Arc<Faults>);

struct FaultyFile(Box<dyn Target>, Arc<Faults>);

impl Faults {
    fn wait(&self) {
        while self.stuck.load(SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Target for FaultyFile {
    fn stat(&self) -> io::Result<Stat> {
        self.0.stat()
    }

    fn write(&mut self, bytes: &[u8], at: u64) -> io::Result<()> {
        self.1.wait();
        if self.1.is_full.load(SeqCst) {
            let left = self.1.left.load(SeqCst);
            let n = usize::try_from(left).unwrap().min(bytes.len());
            self.0.write(&bytes[..n], at)?;
            self.1.left.store(left - n as u64, SeqCst);
            if n < bytes.len() {
                return Err(io::ErrorKind::StorageFull.into());
            }
            return Ok(());
        }
        self.0.write(bytes, at)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.1.flushed.fetch_add(1, SeqCst);
        if self.1.no_flush.load(SeqCst) { Err(io::Error::other("bad sector")) } else { self.0.flush() }
    }

    fn finish(&mut self, time: SystemTime) -> io::Result<Stat> {
        self.0.finish(time)
    }
}

impl Volume for Faulty {
    fn create(&self, name: &str) -> io::Result<Box<dyn Target>> {
        self.1.created.fetch_add(1, SeqCst);
        Volume::create(&self.0, name).map(|file| Box::new(FaultyFile(file, self.1.clone())) as Box<dyn Target>)
    }

    fn change(&self, name: &str) -> io::Result<Box<dyn Target>> {
        Volume::change(&self.0, name).map(|file| Box::new(FaultyFile(file, self.1.clone())) as Box<dyn Target>)
    }

    fn read(&self, name: &str, wait: Wait) -> io::Result<File> {
        if self.1.no_read.load(SeqCst) {
            return Err(io::Error::other("bad sector"));
        }
        let file = self.0.read(name, wait)?;
        happens(&self.1.after_open);
        Ok(file)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if self.1.no_rename.load(SeqCst) { Err(io::ErrorKind::StorageFull.into()) } else { self.0.rename(from, to) }
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name)
    }

    fn remove_dir(&self, name: &str) -> io::Result<()> {
        self.0.remove_dir(name)
    }

    fn stat(&self, name: &str) -> io::Result<Stat> {
        happens(&self.1.before_stat);
        let stat = self.0.stat(name);
        happens(&self.1.after_stat);
        stat
    }

    fn each(&self, name: &str, each: &mut dyn FnMut(&[u8], &Stat) -> bool) -> io::Result<()> {
        let mut all = Vec::new();
        self.0.each(name, &mut |name, stat| {
            all.push((name.to_vec(), *stat));
            true
        })?;
        if all.iter().any(|(_, stat)| stat.kind == uniproxy_io::file::Kind::File) {
            happens(&self.1.after_listing);
        }
        let _ = all.iter().all(|(name, stat)| each(name, stat));
        Ok(())
    }

    fn free(&self) -> io::Result<u64> {
        match self.1.free.load(SeqCst) {
            0 => self.0.free(),
            n => Ok(n),
        }
    }
}
