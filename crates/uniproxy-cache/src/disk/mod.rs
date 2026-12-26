//! The cache on the disk: one for a site, which all its threads share, for what is too large for the
//! memory and for what is to be there after a restart.
//!
//! It takes and gives what the cache in memory would, by the same rules (`policy`), but for one thing:
//! an answer to a request with credentials never gets here, whatever the server allows.
//!
//! Every answer is a file ([`head`] tells how it begins, [`name`] how it is called). What is there is
//! known in memory ([`index`]), so that a request for something else costs no look at the disk.
//! Files are written on a thread beside the event loops ([`write`]), and found again by another one
//! after a start ([`load`]). To read one is up to the caller, on a thread that may wait
//! ([`Question::read`]).

mod head;
mod index;
mod load;
mod name;
mod read;
mod volume;
mod write;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use uniproxy_io::file::File;

use crate::config::{CacheConfig, ConfigError};
use crate::flight::{Flight, Lead};
use crate::forgotten::Forgotten;
use crate::found::SMALL;
use crate::key::Primary;
use crate::old::Old;
use crate::policy::RequestInfo;
use crate::shown::{Life, Shown, Validators};
use index::{Gone, Index, Known, Meant, Rules, change_of};
use name::{Name, Place, variant_hash};
use write::{Job, Renewal, Writer};

pub use head::Head;
pub use read::{Question, Stored};
pub use volume::{Target, Volume};
pub(crate) use write::Saving;

/// The files of one cache. With what the index keeps of each (some 150 bytes), this is what its memory
/// is bounded by.
pub const MOST_FILES: usize = 500_000;
/// Answers that are on their way to the disk at the same time.
const MOST_AT_ONCE: usize = 16 * 1024;
/// Resources whose files are looked for on the disk to be removed.
const MOST_SOUGHT: usize = 64 * 1024;
/// For so many seconds nobody asks a disk that did not answer in time.
const REST: u64 = 5;
/// The operator is told of trouble once in so many seconds.
const TELL_EVERY: u64 = 60;

/// `cache.disk` of a site. Sizes are in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskConfig {
    /// What all files may take together.
    pub size: u64,
    /// The largest answer that is stored, headers and body.
    pub max_object: u64,
    /// While less than this is free on the disk, nothing is stored.
    pub min_free: u64,
}

impl DiskConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        match self {
            DiskConfig { size: 0, .. } => Err(ConfigError::ZeroTotalSize),
            DiskConfig { max_object: 0, .. } => Err(ConfigError::ZeroMaxObjectSize),
            DiskConfig { size, max_object, .. } if *max_object > size / 2 => {
                let as_usize = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
                Err(ConfigError::MaxObjectTooLarge { max: as_usize(*max_object), limit: as_usize(size / 2) })
            }
            _ => Ok(()),
        }
    }
}

/// What the process around the cache does for it.
#[derive(Debug, Clone, Copy)]
pub struct Host {
    /// UNIX seconds.
    pub now: fn() -> u64,
    /// The process has been told to end, and another one may serve already: nothing is stored any more.
    pub stopping: fn() -> bool,
    /// Tells the operator.
    pub tell: fn(&str),
}

/// What has come of the cache since the process began, and what is in it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskStats {
    pub hits: u64,
    pub misses: u64,
    /// Answers that were stored.
    pub stored: u64,
    /// Answers that were not, for the disk was too slow, too full or broken.
    pub given_up: u64,
    /// Files that had to make room for others.
    pub evicted: u64,
    pub files: usize,
    /// What they take, with what is being written.
    pub bytes: u64,
    pub size: u64,
    /// What was there at the start is not known yet.
    pub loading: bool,
}

struct Limits {
    size: u64,
    max_object: u64,
    min_free: u64,
    /// Those of the cache in memory.
    rules: CacheConfig,
}

#[derive(Default)]
struct Counts {
    hits: AtomicU64,
    misses: AtomicU64,
    stored: AtomicU64,
    given_up: AtomicU64,
    evicted: AtomicU64,
}

/// What all threads and the two of the cache itself work with.
struct Shared {
    /// Of the site.
    name: String,
    volume: Box<dyn Volume>,
    limits: Limits,
    host: Host,
    index: Index,
    /// Which resources have changed. (By the hash of the resource: that is all that is known of a file.)
    changes: Forgotten,
    counts: Counts,
    /// Answers that are being written: as in memory, one at a time for each.
    writing: Mutex<HashMap<Place, Vec<Name>>>,
    /// Held while a file gets its name and the index hears of it, and while one is removed: never by who has clients.
    naming: Mutex<()>,
    /// Bytes that wait to be written.
    waiting: AtomicU64,
    /// Resources that have changed while there may be files of them that the index does not know.
    sought: Mutex<HashSet<u128>>,
    /// The thread that writes has been told to give everything up, and has not done it yet.
    clearing: AtomicBool,
    /// The directory was read once, and a second time: from then on the index knows every file.
    loaded: AtomicBool,
    settled: AtomicBool,
    /// A number of this process, for the names of files that are not whole yet.
    process: u64,
    drafts: AtomicU64,
    rests_until: AtomicU64,
    told: AtomicU64,
}

struct Handle {
    shared: Arc<Shared>,
    /// To the thread that writes. It ends when nobody has this any more.
    jobs: Sender<Job>,
}

/// The cache on the disk. A clone is another handle to the same.
#[derive(Clone)]
pub struct Disk(Arc<Handle>);

impl fmt::Debug for Disk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Disk").field("site", &self.shared().name).field("stats", &self.stats()).finish_non_exhaustive()
    }
}

/// The caches of the process, for the operator.
static ALL: Mutex<Vec<Weak<Handle>>> = Mutex::new(Vec::new());

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A request that has asked the disk in vain, or has not asked it: where its answer would be, and when
/// the server was asked for it.
#[derive(Clone)]
pub(crate) struct Asked {
    pub disk: Disk,
    place: Place,
    asked: u64,
}

/// A file that may be the answer.
#[derive(Debug)]
pub(crate) struct Candidate {
    known: Known,
    /// Somebody else is being sent it.
    pub open: Option<Arc<Stored>>,
}

impl Disk {
    /// The cache of the site `name` in `volume`, with the rules of the one in memory. Starts its two
    /// threads.
    pub fn start(name: &str, volume: Box<dyn Volume>, config: DiskConfig, memory: &CacheConfig, host: Host) -> io::Result<Disk> {
        config.validate().map_err(io::Error::other)?;
        let shared = Arc::new(Shared {
            name: name.to_owned(),
            volume,
            limits: Limits {
                size: config.size,
                max_object: config.max_object,
                min_free: config.min_free,
                rules: *memory,
            },
            host,
            index: Index::new(),
            changes: Forgotten::new(),
            counts: Counts::default(),
            writing: Mutex::default(),
            naming: Mutex::default(),
            waiting: AtomicU64::new(0),
            sought: Mutex::default(),
            clearing: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            settled: AtomicBool::new(false),
            process: RandomState::new().hash_one(std::process::id()),
            drafts: AtomicU64::new(0),
            rests_until: AtomicU64::new(0),
            told: AtomicU64::new(0),
        });
        let (jobs, to_do) = channel();
        let writer = Writer::new(shared.clone());
        let thread = |name: &str| std::thread::Builder::new().name(name.to_owned());
        thread("uniproxy-cache").spawn(move || writer.run(to_do))?;
        let disk = Disk(Arc::new(Handle { shared, jobs }));
        let handle = Arc::downgrade(&disk.0);
        lock(&ALL).push(handle.clone());
        thread("uniproxy-cache-load").spawn(move || load::run(&handle))?;
        Ok(disk)
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.0.shared
    }

    /// Of the site.
    pub fn name(&self) -> &str {
        &self.shared().name
    }

    pub(crate) fn max_object(&self) -> u64 {
        self.shared().limits.max_object
    }

    /// False: the thread has gone.
    fn send(&self, job: Job) -> bool {
        self.0.jobs.send(job).is_ok()
    }

    fn remove_all(&self, gone: Vec<Gone>) {
        if !gone.is_empty() {
            self.send(Job::Remove(gone));
        }
    }

    /// Removes a file that is open. It stays open until that is done.
    fn remove_open(&self, name: Name, file: Arc<File>) {
        self.shared().index.remove(name, |known| known.inode == file.facts().inode);
        self.remove_all(vec![Gone { name, meant: Meant::Open(file) }]);
    }

    pub(crate) fn asked(&self, primary: &Primary) -> Asked {
        Asked { disk: self.clone(), place: Place::of(primary), asked: self.shared().changes.now() }
    }

    /// Forgets the resource, in all scopes and variants, with what is on its way from the server. Its
    /// files are removed soon after; one that a crash leaves there until then counts at the next start.
    pub(crate) fn forget(&self, primary: &Primary) {
        let (shared, resource) = (self.shared(), Place::of(primary).resource);
        shared.changes.forget(change_of(resource, &shared.changes));
        // (Whichever file has the name by now: it was stored before the change.)
        self.remove_all(shared.index.remove_all(resource, |_| true).into_iter().map(|gone| Gone { meant: Meant::Any, ..gone }).collect());
        // Another process may have stored it, or an earlier one, and it is not known here.
        if !shared.settled.load(Relaxed) || (shared.host.stopping)() {
            let mut sought = lock(&shared.sought);
            if sought.len() >= MOST_SOUGHT {
                drop(sought);
                self.clear();
            } else if sought.insert(resource) && sought.len() == 1 {
                self.send(Job::Seek);
            }
        }
    }

    /// Forgets everything, and says how many files that were, and what they took.
    pub fn clear(&self) -> (usize, u64) {
        let shared = self.shared();
        let had = (shared.index.files(), shared.index.bytes());
        shared.changes.forget_all();
        if !shared.clearing.swap(true, Relaxed) {
            self.send(Job::Clear);
        }
        had
    }

    /// The disk has not answered in time: for a while nobody asks it.
    pub(crate) fn is_slow(&self) {
        let shared = self.shared();
        shared.rests_until.store((shared.host.now)().saturating_add(REST), Relaxed);
        shared.tell("the disk does not answer in time, the servers are asked instead");
    }

    pub fn stats(&self) -> DiskStats {
        let shared = self.shared();
        let count = |n: &AtomicU64| n.load(Relaxed);
        DiskStats {
            hits: count(&shared.counts.hits),
            misses: count(&shared.counts.misses),
            stored: count(&shared.counts.stored),
            given_up: count(&shared.counts.given_up),
            evicted: count(&shared.counts.evicted),
            files: shared.index.files(),
            bytes: shared.index.bytes(),
            size: shared.limits.size,
            loading: !shared.loaded.load(Relaxed),
        }
    }

    /// Reads the directory now, on this thread. (It is done twice after the start anyway.)
    #[doc(hidden)]
    pub fn look_again(&self) {
        load::pass(&Arc::downgrade(&self.0));
    }

    /// The open file is not used any more.
    fn close(&self, file: &Arc<File>) {
        // Whoever closes a file that was removed waits for the disk.
        if file.is_removed() {
            self.send(Job::Close(file.clone()));
        }
    }
}

impl Asked {
    /// The same moment for another part of the resource.
    pub fn about(&self, primary: &Primary) -> Asked {
        Asked { place: Place::of(primary), ..self.clone() }
    }

    /// The file that may be the answer to the request. `only_fresh`: nothing else would help. This looks at no
    /// disk.
    pub fn find(&self, info: &RequestInfo, now: u64, only_fresh: bool) -> Option<Candidate> {
        let shared = self.disk.shared();
        let mut gone = Vec::new();
        let is_asked = shared.rests_until.load(Relaxed) <= now && shared.index.files() > 0;
        let variant_of = |vary| variant_hash(&info.variants.encode(vary));
        let found = if is_asked { shared.index.find(self.place, &shared.rules(now), variant_of, &mut gone) } else { None };
        self.disk.remove_all(gone);
        let found = found.filter(|(known, _)| !only_fresh || known.is_fresh(now));
        if found.is_none() {
            self.missed();
        }
        found.map(|(known, open)| Candidate { known, open: open.filter(|open| open.is_for(info, now)) })
    }

    pub fn missed(&self) {
        self.disk.shared().counts.misses.fetch_add(1, Relaxed);
    }

    pub fn hit(&self) {
        self.disk.shared().counts.hits.fetch_add(1, Relaxed);
    }

    /// `small`: bodies up to this size are read with the head; 0 if nobody needs the body. Those of an earlier
    /// process are read once in any case, as long as they are not too long for it, to compare them with
    /// their checksum.
    pub fn question(&self, candidate: &Candidate, info: &RequestInfo, small: u64, now: u64) -> Question {
        let known = candidate.known;
        let small = if small == 0 || known.checked { small } else { SMALL };
        Question { disk: self.disk.clone(), known, primary: info.primary.key.clone(), variant: info.variants.encode(known.name.vary), small, now }
    }

    /// Begins to store an answer that may be stored. `None`: another one is being stored for the same
    /// request, or this one is too large, or the disk has too much to do. `flight`: those who read it meanwhile.
    pub fn begin(&self, info: &RequestInfo, (shown, vary): (&Shown, u8), header_bytes: usize, content_length: Option<u64>, flight: Option<Arc<Flight>>) -> Option<Saving> {
        let shared = self.disk.shared();
        let told = (header_bytes as u64).saturating_add(content_length.unwrap_or(0));
        // (Who is refused here has been refused by `lookup` already.)
        let is_personal = info.authorization;
        if is_personal || told > shared.limits.max_object || (shared.host.stopping)() || shared.has_changed(self.place.resource, self.asked) {
            return None;
        }
        let variant = info.variants.encode(vary);
        let name = Name::new(self.place, vary, &variant);
        let nothing = Head {
            primary: info.primary.key.clone(),
            vary,
            variant,
            status: 0,
            headers: Vec::new(),
            origin: Validators::default(),
            response_time: 0,
            initial_age: 0,
            life: Life::of(0),
            len: 0,
            sum: [0; 16],
        };
        let head = nothing.saying(shown);
        {
            let mut writing = lock(&shared.writing);
            if writing.len() >= MOST_AT_ONCE {
                shared.counts.given_up.fetch_add(1, Relaxed);
                return None;
            }
            let of_request = writing.entry(self.place).or_default();
            if of_request.contains(&name) || (vary != 0 && of_request.len() >= shared.limits.rules.max_secondary_entries) {
                return None;
            }
            of_request.push(name);
        }
        Some(Saving::new(self.disk.clone(), shared.drafts.fetch_add(1, Relaxed), name, head, self.asked, flight))
    }

    /// The server has said that the answer which `old` was is still good, and it says of itself what stands there
    /// now: so does its file from soon on. `lead` is held until then.
    pub fn renew(&self, old: &Old, lead: Option<Lead>) {
        let name = Name::new(self.place, old.vary, &old.variant);
        self.disk.send(Job::Renew(Box::new(Renewal { name, shown: old.shown.clone(), asked: self.asked, lead })));
    }

    /// The answer in this file is of no use any more.
    pub fn remove(&self, stored: &Stored) {
        self.disk.remove_open(stored.name, stored.file.clone());
    }
}

impl Shared {
    fn has_changed(&self, resource: u128, asked: u64) -> bool {
        self.changes.has_changed(change_of(resource, &self.changes), asked)
    }

    fn rules(&self, now: u64) -> Rules<'_> {
        let rules = &self.limits.rules;
        Rules { now, variants: rules.max_secondary_entries, in_pieces: rules.slice.is_some(), changes: &self.changes }
    }

    /// The answer `name` is not being written any more.
    fn written(&self, name: Name) {
        let mut writing = lock(&self.writing);
        if let Some(of_request) = writing.get_mut(&name.place) {
            of_request.retain(|one| *one != name);
            if of_request.is_empty() {
                writing.remove(&name.place);
            }
        }
    }

    fn take_sought(&self) -> HashSet<u128> {
        std::mem::take(&mut lock(&self.sought))
    }

    /// Tells the operator, but not all the time.
    fn tell(&self, what: &str) {
        let (now, last) = ((self.host.now)(), self.told.load(Relaxed));
        let is_time = last == 0 || last.saturating_add(TELL_EVERY) <= now;
        if is_time && self.told.compare_exchange(last, now.max(1), Relaxed, Relaxed).is_ok() {
            (self.host.tell)(&format!("cache of {} on the disk: {what}", self.name));
        }
    }
}

/// The name of a file, made anew from what was read of it. For the fuzzer: it must be the same.
#[doc(hidden)]
pub fn name_again(file: &[u8]) -> Option<String> {
    match name::kind(file) {
        name::Kind::Stored(name) => name.path().rsplit('/').next().map(str::to_owned),
        _ => None,
    }
}

/// The caches on the disk of this process.
pub fn all() -> Vec<Disk> {
    let mut all = lock(&ALL);
    all.retain(|disk| disk.strong_count() > 0);
    all.iter().filter_map(Weak::upgrade).map(Disk).collect()
}
