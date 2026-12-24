//! The files that a thread has sent lately, and how they come from the disk.
//!
//! Small files are kept whole, large ones open. What is here is looked at again once a second: the
//! name is opened anew, and only a file that has changed is read again.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_files::{Answer, Asked, Coding, Codings, answer, content_type, listing};
use uniproxy_rt::file::{Dir, Disk, Facts, File, Opened, is_absent, is_refused_link};
use uniproxy_rt::{self as rt, aside, note};

use super::{Files, Wanted, is_php};

/// How long nobody looks whether a file has changed.
const FRESH: Duration = Duration::from_secs(1);
/// Files up to this size are kept in memory.
const SMALL: u64 = 64 * 1024;
/// The memory for files, which the threads divide, and what one of them gets at least and at most.
const MEMORY: usize = 256 * 1024 * 1024;
const LEAST_SHARE: usize = 4 * 1024 * 1024;
const MOST_SHARE: usize = 64 * 1024 * 1024;
/// A file that changes while it is read is read again so often.
const TRIES: usize = 3;
/// Entries of a directory that are listed.
const MOST_LISTED: usize = 10_000;

/// A file, or a compressed neighbour of one, as it was when it was looked at.
pub(crate) struct Entry {
    facts: Facts,
    pub content: Content,
    coding: Option<Coding>,
    content_type: Option<&'static str>,
    varies: bool,
    /// The answer to a request that sets no conditions.
    pub whole: Answer,
}

#[derive(Clone)]
pub(crate) enum Content {
    Memory(Rc<[u8]>),
    Disk(Arc<File>),
}

/// What is found for a request.
pub(crate) enum Found {
    File(Rc<Entry>),
    /// A directory, asked for without the slash at its end.
    Dir,
    /// The page that lists a directory.
    List(String),
    Nothing,
}

/// A file with its compressed neighbours.
struct Sheaf {
    plain: Rc<Entry>,
    packed: Vec<Rc<Entry>>,
}

/// What the disk has under a name. It may come from another thread.
enum Seen {
    /// The file and its neighbours, with their bytes if they are small and not known yet.
    File { plain: Raw, packed: Vec<(Coding, Raw)> },
    Dir,
    Nothing,
}

struct Raw {
    file: File,
    bytes: Option<Vec<u8>>,
}

enum Got {
    File(Rc<Sheaf>),
    Dir,
    Nothing,
}

/// One for each thread.
pub(crate) struct Shelf {
    /// By route: its directory, and when it was opened.
    roots: RefCell<HashMap<usize, (Arc<Dir>, Instant)>>,
    known: RefCell<Known>,
}

impl Shelf {
    /// For one of so many threads.
    pub fn new(threads: usize) -> Shelf {
        let share = (MEMORY / threads.max(1)).clamp(LEAST_SHARE, MOST_SHARE);
        Shelf { roots: RefCell::default(), known: RefCell::new(Known { half: share / 2, ..Known::default() }) }
    }

    pub async fn find(&self, route: usize, files: &Arc<Files>, wanted: &Wanted) -> io::Result<Found> {
        let name = &wanted.name;
        if wanted.dir {
            for index in &files.index {
                if let Got::File(sheaf) = self.get(route, files, &below(name, index)).await? {
                    // The first index there is counts.
                    return Ok(if is_php(index.as_bytes()) { Found::Nothing } else { Found::File(sheaf.choose(wanted.codings)) });
                }
            }
            if files.listing
                && let Some(page) = self.list(route, files, wanted).await?
            {
                return Ok(Found::List(page));
            }
        } else {
            match self.get(route, files, name).await? {
                Got::File(sheaf) => return Ok(Found::File(sheaf.choose(wanted.codings))),
                Got::Dir if files.listing || self.has_index(route, files, name).await? => return Ok(Found::Dir),
                Got::Dir | Got::Nothing => {}
            }
        }
        if let Some(fallback) = &files.fallback
            && let Got::File(sheaf) = self.get(route, files, fallback.as_bytes()).await?
        {
            return Ok(Found::File(sheaf.choose(wanted.codings)));
        }
        Ok(Found::Nothing)
    }

    async fn has_index(&self, route: usize, files: &Arc<Files>, name: &[u8]) -> io::Result<bool> {
        for index in &files.index {
            if let Got::File(_) = self.get(route, files, &below(name, index)).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn get(&self, route: usize, files: &Arc<Files>, name: &[u8]) -> io::Result<Got> {
        let now = rt::now();
        let old = match self.known.borrow_mut().get(route, name) {
            Some(slot) if now < slot.looked + FRESH && slot.sheaf.is_current() => return Ok(Got::File(slot.sheaf.clone())),
            // Whoever comes while this one looks takes what there is.
            Some(slot) => {
                slot.looked = now;
                Some(slot.sheaf.clone())
            }
            None => None,
        };
        let seen = self.look(route, files, name, old.as_deref()).await;
        let mut known = self.known.borrow_mut();
        let (plain, packed) = match seen {
            Ok(Seen::File { plain, packed }) => (plain, packed),
            other => {
                known.remove(route, name);
                return other.map(|seen| if matches!(seen, Seen::Dir) { Got::Dir } else { Got::Nothing });
            }
        };
        let varies = !packed.is_empty();
        let old = |facts: &Facts| old.as_ref().and_then(|o| o.all().find(|e| e.facts == *facts));
        let entry = |coding, raw: Raw| Entry::of(name, coding, varies, old(raw.file.facts()), raw);
        let packed = packed.into_iter().map(|(coding, raw)| entry(Some(coding), raw)).collect::<io::Result<_>>()?;
        let sheaf = Rc::new(Sheaf { plain: entry(None, plain)?, packed });
        known.insert(route, name, Slot { looked: now, sheaf: sheaf.clone() });
        Ok(Got::File(sheaf))
    }

    /// Looks at the disk: at once if the kernel has all of it in memory, else on another thread.
    async fn look(&self, route: usize, files: &Arc<Files>, name: &[u8], old: Option<&Sheaf>) -> io::Result<Seen> {
        let dir = match self.root(route, files).await {
            Err(e) if is_absent(&e) => return Ok(Seen::Nothing),
            dir => dir?,
        };
        let known: Vec<Facts> = old.iter().flat_map(|o| o.all()).map(|e| e.facts).collect();
        match look(&dir, files, name, &known, Disk::Never) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let (files, name) = (files.clone(), name.to_vec());
                elsewhere(move || look(&dir, &files, &name, &known, Disk::Wait)).await
            }
            seen => seen,
        }
    }

    /// The directory of a route. It is opened anew every second: a name like `current` may lead to
    /// another one by then.
    async fn root(&self, route: usize, files: &Arc<Files>) -> io::Result<Arc<Dir>> {
        let now = rt::now();
        if let Some((dir, opened)) = self.roots.borrow().get(&route)
            && now < *opened + FRESH
        {
            return Ok(dir.clone());
        }
        let dir = match Dir::at(&files.root, Disk::Never) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let files = files.clone();
                elsewhere(move || Dir::at(&files.root, Disk::Wait)).await?
            }
            dir => dir?,
        };
        let dir = Arc::new(dir);
        self.roots.borrow_mut().insert(route, (dir.clone(), now));
        Ok(dir)
    }

    /// The page for a directory, or `None` if it is not one.
    async fn list(&self, route: usize, files: &Arc<Files>, wanted: &Wanted) -> io::Result<Option<String>> {
        let dir = match self.root(route, files).await {
            Err(e) if is_absent(&e) => return Ok(None),
            dir => dir?,
        };
        let (files, name, path) = (files.clone(), wanted.name.clone(), wanted.path.clone());
        elsewhere(move || {
            let listed = match dir.list(&name, files.links, MOST_LISTED) {
                Err(e) if is_absent(&e) => return Ok(None),
                listed => listed?,
            };
            let shown = |name: &[u8]| (files.names.hidden || !name.starts_with(b".")) && !is_php(name);
            let entries = listed.entries.into_iter().filter(|e| shown(&e.name));
            let mut entries: Vec<_> = entries.map(|e| uniproxy_files::Entry { name: e.name, dir: e.dir, len: e.len, modified: e.modified.secs }).collect();
            Ok(Some(listing(&path, &mut entries)))
        })
        .await
    }
}

/// Does `work` on a thread that may wait for the disk.
pub(super) async fn elsewhere<T: Send + 'static>(work: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<T> {
    aside(work).await.unwrap_or_else(|| Err(io::Error::other("no thread to read the disk")))
}

fn below(dir: &[u8], name: &str) -> Vec<u8> {
    let mut all = dir.to_vec();
    if !all.is_empty() {
        all.push(b'/');
    }
    all.extend_from_slice(name.as_bytes());
    all
}

fn look(dir: &Dir, files: &Files, name: &[u8], known: &[Facts], disk: Disk) -> io::Result<Seen> {
    let open = |name: &[u8]| match dir.open(name, files.links, disk) {
        Ok(Opened::File(file)) => Ok(Some(Seen::File { plain: Raw { file, bytes: None }, packed: Vec::new() })),
        Ok(Opened::Dir) => Ok(Some(Seen::Dir)),
        Ok(Opened::Other) => Ok(None),
        Err(e) if is_absent(&e) => {
            if is_refused_link(&e) {
                files.tell_of_link(name);
            }
            Ok(None)
        }
        Err(e) => Err(e),
    };
    // The bytes of a small file that is not known as it is.
    let read = |name: &[u8], mut raw: Raw| -> io::Result<Option<Raw>> {
        for _ in 0..TRIES {
            let facts = raw.file.facts();
            if facts.len > SMALL || known.contains(facts) {
                return Ok(Some(raw));
            }
            if let Some(bytes) = whole(&raw.file, disk)? {
                return Ok(Some(Raw { bytes: Some(bytes), ..raw }));
            }
            raw = match open(name)? {
                Some(Seen::File { plain, .. }) => plain,
                _ => return Ok(None),
            };
        }
        Err(io::Error::other("the file changes all the time"))
    };
    let plain = match open(name)? {
        Some(Seen::File { plain, .. }) => match read(name, plain)? {
            Some(raw) => raw,
            None => return Ok(Seen::Nothing),
        },
        other => return Ok(other.unwrap_or(Seen::Nothing)),
    };
    let mut packed = Vec::new();
    for coding in &files.codings {
        let beside = [name, coding.suffix().as_bytes()].concat();
        // One that is older than the file was made from what the file was before.
        if let Some(Seen::File { plain: raw, .. }) = open(&beside)?
            && raw.file.facts().modified >= plain.file.facts().modified
            && let Some(raw) = read(&beside, raw)?
        {
            packed.push((*coding, raw));
        }
    }
    Ok(Seen::File { plain, packed })
}

/// All bytes of `file`, or `None` if it has changed meanwhile.
fn whole(file: &File, disk: Disk) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = vec![0; usize::try_from(file.facts().len).unwrap_or(0)];
    let mut at = 0;
    while at < bytes.len() {
        match file.read_at(&mut bytes[at..], at as u64, disk)? {
            0 => return Ok(None),
            n => at += n,
        }
    }
    Ok(file.is_unchanged()?.then_some(bytes))
}

impl Files {
    /// Once for each configuration: a link that is not followed looks like a file that is missing.
    fn tell_of_link(&self, name: &[u8]) {
        if !self.told.swap(true, std::sync::atomic::Ordering::Relaxed) {
            let (root, name) = (self.root.display(), String::from_utf8_lossy(name).escape_debug().to_string());
            note!("files: \"{name}\" below {root} goes through a symbolic link that is not followed (files.symlinks)");
        }
    }
}

impl Sheaf {
    fn all(&self) -> impl Iterator<Item = &Rc<Entry>> {
        std::iter::once(&self.plain).chain(&self.packed)
    }

    /// The first of `codings` that there is.
    fn choose(&self, codings: Codings) -> Rc<Entry> {
        codings.iter().find_map(|c| self.packed.iter().find(|e| e.coding == Some(c))).unwrap_or(&self.plain).clone()
    }

    /// A file that is sent from the disk must be the one whose length is told. To ask that costs
    /// little beside sending a large file.
    fn is_current(&self) -> bool {
        self.all().all(|e| match &e.content {
            Content::Memory(_) => true,
            Content::Disk(file) => file.is_unchanged().unwrap_or(false),
        })
    }

    /// The memory it takes under the name `key`, and the files it holds open.
    fn weight(&self, key: &[u8]) -> (usize, usize) {
        self.all().fold((key.len(), 0), |(bytes, open), e| match &e.content {
            Content::Memory(m) => (bytes + 1024 + m.len(), open),
            Content::Disk(_) => (bytes + 1024, open + 1),
        })
    }
}

impl Entry {
    /// `old` has the same content.
    fn of(name: &[u8], coding: Option<Coding>, varies: bool, old: Option<&Rc<Entry>>, raw: Raw) -> io::Result<Rc<Entry>> {
        if let Some(old) = old.filter(|old| old.varies == varies && old.coding == coding) {
            return Ok(old.clone());
        }
        let facts = *raw.file.facts();
        let content = match (raw.bytes, old) {
            (Some(bytes), _) => Content::Memory(bytes.into()),
            (None, Some(old)) => old.content.clone(),
            (None, None) => Content::Disk(Arc::new(raw.file)),
        };
        let mut entry = Entry {
            facts,
            content,
            coding,
            content_type: content_type(name),
            varies,
            whole: Answer { status: 0, headers: Vec::new(), len: 0, content: uniproxy_files::Content::Nothing },
        };
        entry.whole = entry.answer(std::iter::empty(), false);
        Ok(Rc::new(entry))
    }

    /// The answer to a request with these `conditions`.
    pub fn answer<'a>(&self, conditions: impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone, head: bool) -> Answer {
        let found = uniproxy_files::Found {
            len: self.facts.len,
            modified: self.facts.modified.secs,
            nanos: self.facts.modified.nanos,
            content_type: self.content_type,
            coding: self.coding,
            varies: self.varies,
        };
        answer(&Asked { headers: conditions, head }, &found)
    }
}

struct Slot {
    looked: Instant,
    sheaf: Rc<Sheaf>,
}

/// Two halves: what is asked for goes to the young one, and when that is full it becomes the old
/// one, whose files are gone if nobody has asked for them since.
#[derive(Default)]
struct Known {
    young: Half,
    old: Half,
    /// How much memory one half may take.
    half: usize,
    /// The key under which something is looked for: made here, not anew each time.
    key: Vec<u8>,
}

#[derive(Default)]
struct Half {
    slots: HashMap<Vec<u8>, Slot>,
    bytes: usize,
    open: usize,
}

/// Files of one half that are held open.
const MOST_OPEN: usize = 32;

impl Known {
    fn name(&mut self, route: usize, name: &[u8]) {
        self.key.clear();
        self.key.extend_from_slice(&(route as u64).to_ne_bytes());
        self.key.extend_from_slice(name);
    }

    fn get(&mut self, route: usize, name: &[u8]) -> Option<&mut Slot> {
        self.name(route, name);
        if !self.young.slots.contains_key(&self.key)
            && let Some(slot) = self.old.remove(&self.key)
        {
            self.put(slot);
        }
        self.young.slots.get_mut(&self.key)
    }

    fn insert(&mut self, route: usize, name: &[u8], slot: Slot) {
        self.remove(route, name);
        self.put(slot);
    }

    fn remove(&mut self, route: usize, name: &[u8]) {
        self.name(route, name);
        self.young.remove(&self.key);
        self.old.remove(&self.key);
    }

    /// Under the present key, which is in neither half.
    fn put(&mut self, slot: Slot) {
        let (bytes, open) = slot.sheaf.weight(&self.key);
        if self.young.bytes + bytes > self.half || self.young.open + open > MOST_OPEN {
            self.old = std::mem::take(&mut self.young);
        }
        self.young.bytes += bytes;
        self.young.open += open;
        self.young.slots.insert(self.key.clone(), slot);
    }
}

impl Half {
    fn remove(&mut self, key: &[u8]) -> Option<Slot> {
        let slot = self.slots.remove(key)?;
        let (bytes, open) = slot.sheaf.weight(key);
        self.bytes -= bytes;
        self.open -= open;
        Some(slot)
    }
}
