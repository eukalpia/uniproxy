//! The files that a thread has sent lately, and how they come from the disk.
//!
//! Small files are kept whole, large ones open, and those in between both ways: to encrypt or to
//! compress them their bytes are needed, and to a plain connection they go from inside the kernel.
//! What is here is looked at again once a second: the name is opened anew, and only a file that has
//! changed is read again.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_files::{Answer, Asked, Coding, Codings, answer, content_type, listing};
use uniproxy_rt::file::{Dir, Disk, Facts, File, Opened, is_absent, is_refused_link};
use uniproxy_rt::{self as rt, aside, note};

use uniproxy_config::model::{Fallback, is_program_source};

use super::quick::Heads;
use super::{Files, Wanted, is_svgz};

/// How long nobody looks whether a file has changed.
const FRESH: Duration = Duration::from_secs(1);
/// Files up to this size are kept in memory.
const SMALL: u64 = 64 * 1024;
/// From this size on a call of its own to send the file costs less than to copy its bytes.
const WORTH_A_CALL: u64 = 16 * 1024;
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
    /// The file that the content in memory was read from, as long as the kernel has it in memory as
    /// well and there is room among the open files. Only [`Known`] changes this, which counts them.
    open: RefCell<Option<Rc<Held>>>,
    pub(super) heads: Heads,
}

/// A file that is held open beside its bytes.
pub(crate) struct Held {
    pub file: File,
    verified: Verified,
}

/// The turn of the event loop in which something was last seen to be as it was. The system is asked
/// once in a turn, however many requests are answered in it.
#[derive(Default)]
struct Verified(Cell<Option<Instant>>);

impl Verified {
    fn or(&self, look: impl FnOnce() -> bool) -> bool {
        let now = Some(rt::now());
        let same = self.0.get() == now || look();
        self.0.set(now.filter(|_| same));
        same
    }
}

impl Held {
    #[cfg(test)]
    pub(crate) fn new_for_test(file: File) -> Held {
        Held { file, verified: Verified::default() }
    }

    pub fn is_unchanged(&self) -> bool {
        self.verified.or(|| self.file.is_unchanged().unwrap_or(false))
    }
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
    /// The page for this status.
    Refused(u16),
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
    /// For one of so many threads, which may hold `open` files open together.
    pub fn new(threads: usize, open: usize) -> Shelf {
        let threads = threads.max(1);
        let share = (MEMORY / threads).clamp(LEAST_SHARE, MOST_SHARE);
        let known = Known { half: share / 2, half_open: (open / threads / 2).max(LEAST_OPEN), ..Known::default() };
        Shelf { roots: RefCell::default(), known: RefCell::new(known) }
    }

    /// The file `name` below `dir`, if it need not be looked for: nearly all requests are for one that
    /// somebody has asked for in the last second.
    pub fn known(&self, route: usize, dir: &[u8], name: &[u8], codings: Codings) -> Option<Rc<Entry>> {
        let mut known = self.known.borrow_mut();
        let slot = known.get(route, dir, name)?;
        (rt::now() < slot.looked + FRESH && slot.is_current()).then(|| slot.sheaf.choose(codings))
    }

    pub async fn find(&self, route: usize, files: &Arc<Files>, wanted: &Wanted) -> io::Result<Found> {
        let name = &wanted.name;
        if wanted.dir {
            for index in &files.index {
                // A program is never served, so it is no index: the next one counts.
                if is_program_source(index.as_bytes()) {
                    continue;
                }
                if let Got::File(sheaf) = self.get(route, files, &below(name, index)).await? {
                    // The first index there is that is served counts.
                    return Ok(Found::File(sheaf.choose(wanted.codings)));
                }
            }
            if files.random_index
                && let Some(name) = self.any_of(route, files, name).await?
                && let Got::File(sheaf) = self.get(route, files, &name).await?
            {
                return Ok(Found::File(sheaf.choose(wanted.codings)));
            }
            if files.listing
                && let Some(page) = self.list(route, files, wanted).await?
            {
                return Ok(Found::List(page));
            }
        } else {
            match self.get(route, files, name).await? {
                Got::File(sheaf) => return Ok(Found::File(sheaf.choose(wanted.codings))),
                Got::Dir if files.listing || files.random_index || self.has_index(route, files, name).await? => return Ok(Found::Dir),
                Got::Dir | Got::Nothing => {}
            }
        }
        for fallback in &files.fallback {
            let candidate = match fallback {
                Fallback::Status(status) => return Ok(Found::Refused(*status)),
                Fallback::File(name) => name,
            };
            // (The root itself has no name.)
            if name.is_empty() && fallback.is_of_path() {
                continue;
            }
            let candidate = candidate.split(Fallback::PATH).map(str::as_bytes).collect::<Vec<_>>().join(name.as_slice());
            if !is_program_source(&candidate)
                && let Got::File(sheaf) = self.get(route, files, &candidate).await?
            {
                return Ok(Found::File(sheaf.choose(wanted.codings)));
            }
        }
        Ok(Found::Nothing)
    }

    async fn has_index(&self, route: usize, files: &Arc<Files>, name: &[u8]) -> io::Result<bool> {
        for index in &files.index {
            if is_program_source(index.as_bytes()) {
                continue;
            }
            if let Got::File(_) = self.get(route, files, &below(name, index)).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn get(&self, route: usize, files: &Arc<Files>, name: &[u8]) -> io::Result<Got> {
        let now = rt::now();
        let old = match self.known.borrow_mut().get(route, b"", name) {
            Some(slot) if now < slot.looked + FRESH && slot.is_current() => return Ok(Got::File(slot.sheaf.clone())),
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
        let mut files = Vec::new();
        let mut entry = |coding, raw: Raw| {
            let (entry, file) = Entry::of(name, coding, varies, old(raw.file.facts()), raw);
            files.push(file);
            entry
        };
        let sheaf = Rc::new(Sheaf { plain: entry(None, plain), packed: packed.into_iter().map(|(coding, raw)| entry(Some(coding), raw)).collect() });
        known.insert(route, name, Slot { looked: now, verified: Verified::default(), sheaf: sheaf.clone() }, files);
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

    /// Some file in the directory `name`, another one every time.
    async fn any_of(&self, route: usize, files: &Arc<Files>, name: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let dir = match self.root(route, files).await {
            Err(e) if is_absent(&e) => return Ok(None),
            dir => dir?,
        };
        let (files, name) = (files.clone(), name.to_vec());
        elsewhere(move || {
            let listed = match dir.list(&name, files.links, &|real| files.may_link_to(real), MOST_LISTED) {
                Err(e) if is_absent(&e) => return Ok(None),
                listed => listed?,
            };
            let mut names: Vec<Vec<u8>> = listed.entries.into_iter().filter(|e| !e.dir && files.shows(&e.name)).map(|e| e.name).collect();
            names.sort_unstable();
            // (A compressed neighbour is not a file of its own.)
            let is_beside = |name: &[u8]| files.codings.iter().any(|c| name.strip_suffix(c.suffix().as_bytes()).is_some_and(|of| names.binary_search_by(|n| n.as_slice().cmp(of)).is_ok()));
            let own: Vec<&Vec<u8>> = names.iter().filter(|n| !is_beside(n)).collect();
            let mut random = [0; 8];
            // (Without random numbers it is the first one, always.)
            let _ = getrandom::fill(&mut random);
            let chosen = own.get((u64::from_ne_bytes(random) % own.len().max(1) as u64) as usize);
            Ok(chosen.map(|file| {
                let mut all = Vec::with_capacity(name.len() + 1 + file.len());
                push_below(&mut all, &name, file);
                all
            }))
        })
        .await
    }

    /// The page for a directory, or `None` if it is not one.
    async fn list(&self, route: usize, files: &Arc<Files>, wanted: &Wanted) -> io::Result<Option<String>> {
        let dir = match self.root(route, files).await {
            Err(e) if is_absent(&e) => return Ok(None),
            dir => dir?,
        };
        let (files, name, path) = (files.clone(), wanted.name.clone(), wanted.path.clone());
        elsewhere(move || {
            let listed = match dir.list(&name, files.links, &|real| files.may_link_to(real), MOST_LISTED) {
                Err(e) if is_absent(&e) => return Ok(None),
                listed => listed?,
            };
            let entries = listed.entries.into_iter().filter(|e| files.shows(&e.name));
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
    let mut all = Vec::with_capacity(dir.len() + 1 + name.len());
    push_below(&mut all, dir, name.as_bytes());
    all
}

fn push_below(all: &mut Vec<u8>, dir: &[u8], name: &[u8]) {
    all.extend_from_slice(dir);
    if !dir.is_empty() {
        all.push(b'/');
    }
    all.extend_from_slice(name);
}

fn look(dir: &Dir, files: &Files, name: &[u8], known: &[Facts], disk: Disk) -> io::Result<Seen> {
    let open = |name: &[u8]| match dir.open(name, files.links, &|real| files.may_link_to(real), disk) {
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
    // An .svgz is gzip already: a variant of it would be a second encoding of the same bytes.
    for coding in files.codings.iter().filter(|_| !is_svgz(name)) {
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
    /// Whether an entry of a directory with this name is served.
    fn shows(&self, name: &[u8]) -> bool {
        (self.names.hidden || !name.starts_with(b".")) && !is_program_source(name)
    }

    /// Whether a link may lead to the file of this name: not if the name itself is not served.
    fn may_link_to(&self, real: &[u8]) -> bool {
        uniproxy_files::may_link_to(real, self.names) && !is_program_source(real)
    }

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
            Content::Memory(m) => (bytes + 1024 + m.len(), open + usize::from(e.open.borrow().is_some())),
            Content::Disk(_) => (bytes + 1024, open + 1),
        })
    }

    /// Holds these files open beside the bytes of its entries, one for each of them in their order.
    fn hold(&self, files: impl IntoIterator<Item = Option<File>>) {
        for (entry, file) in self.all().zip(files) {
            *entry.open.borrow_mut() = file.map(|file| Rc::new(Held { file, verified: Verified::default() }));
        }
    }

    /// Closes the files that it can do without.
    fn let_go(&self) {
        self.all().for_each(|e| *e.open.borrow_mut() = None);
    }
}

impl Entry {
    /// `old` has the same content. The file is given back if it is worth to be held open beside its
    /// bytes.
    fn of(name: &[u8], coding: Option<Coding>, varies: bool, old: Option<&Rc<Entry>>, raw: Raw) -> (Rc<Entry>, Option<File>) {
        // An .svgz is sent with the gzip encoding its bytes have.
        let coding = coding.or_else(|| is_svgz(name).then_some(Coding::Gzip));
        let facts = *raw.file.facts();
        let (content, file) = match (raw.bytes, old) {
            (Some(bytes), _) => (Content::Memory(bytes.into()), Some(raw.file)),
            (None, Some(old)) => (old.content.clone(), Some(raw.file)),
            (None, None) => (Content::Disk(Arc::new(raw.file)), None),
        };
        let both = matches!(content, Content::Memory(_)) && facts.len >= WORTH_A_CALL;
        let file = file.filter(|file| both && file.is_in_memory(0, facts.len));
        if let Some(old) = old.filter(|old| old.varies == varies && old.coding == coding) {
            return (old.clone(), file);
        }
        let mut entry = Entry {
            facts,
            content,
            coding,
            content_type: content_type(name),
            varies,
            whole: Answer { status: 0, headers: Vec::new(), len: 0, content: uniproxy_files::Content::Nothing },
            open: RefCell::default(),
            heads: Heads::default(),
        };
        entry.whole = entry.answer(std::iter::empty(), false);
        (Rc::new(entry), file)
    }

    /// The file itself, if there is one beside the bytes.
    pub fn open(&self) -> Option<Rc<Held>> {
        self.open.borrow().clone()
    }

    /// Its type, if it is there without a coding, so that somebody can change it.
    pub fn plain_type(&self) -> Option<&'static str> {
        self.content_type.filter(|_| self.coding.is_none())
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
    verified: Verified,
    sheaf: Rc<Sheaf>,
}

impl Slot {
    fn is_current(&self) -> bool {
        self.verified.or(|| self.sheaf.is_current())
    }
}

/// Two halves: what is asked for goes to the young one, and when that is full it becomes the old
/// one, whose files are gone if nobody has asked for them since.
#[derive(Default)]
struct Known {
    young: Half,
    old: Half,
    /// How much memory one half may take, and how many files it may hold open.
    half: usize,
    half_open: usize,
    /// The key under which something is looked for: made here, not anew each time.
    key: Vec<u8>,
}

#[derive(Default)]
struct Half {
    slots: HashMap<Vec<u8>, Slot>,
    bytes: usize,
    open: usize,
}

/// One half may hold so many files open in any case.
const LEAST_OPEN: usize = 8;

impl Known {
    fn name(&mut self, route: usize, dir: &[u8], name: &[u8]) {
        self.key.clear();
        self.key.extend_from_slice(&(route as u64).to_ne_bytes());
        push_below(&mut self.key, dir, name);
    }

    /// `dir`: what `name` is below, if it is not all.
    fn get(&mut self, route: usize, dir: &[u8], name: &[u8]) -> Option<&mut Slot> {
        self.name(route, dir, name);
        if !self.young.slots.contains_key(&self.key)
            && let Some(slot) = self.old.remove(&self.key)
        {
            self.put(slot);
        }
        self.young.slots.get_mut(&self.key)
    }

    /// `files` are for [`Sheaf::hold`].
    fn insert(&mut self, route: usize, name: &[u8], slot: Slot, files: Vec<Option<File>>) {
        self.remove(route, name);
        // Not before: what was there may have had the same entries, and was counted with its files.
        slot.sheaf.hold(files);
        self.put(slot);
    }

    fn remove(&mut self, route: usize, name: &[u8]) {
        self.name(route, b"", name);
        self.young.remove(&self.key);
        self.old.remove(&self.key);
    }

    /// Under the present key, which is in neither half.
    fn put(&mut self, slot: Slot) {
        let (bytes, open) = slot.sheaf.weight(&self.key);
        if self.young.bytes + bytes > self.half || self.young.open + open > self.half_open {
            self.old = std::mem::take(&mut self.young);
        }
        if self.young.open + open > self.half_open {
            slot.sheaf.let_go();
        }
        let (bytes, open) = slot.sheaf.weight(&self.key);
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

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use uniproxy_rt::file::Links;

    #[test]
    fn known_rotates_before_dropping_open_file_handles() {
        let dir = std::env::temp_dir().join(format!("uniproxy-known-rot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let data = vec![b'x'; WORTH_A_CALL as usize];
        for name in ["a", "b", "c"] {
            fs::write(dir.join(name), &data).unwrap();
        }
        let root = Dir::at(&dir, Disk::Wait).unwrap();
        let mut known = Known { half: 1024 * 1024, half_open: 2, ..Known::default() };
        let now = Instant::now();
        let mut newest = None;
        for name in [b"a".as_slice(), b"b", b"c"] {
            let Opened::File(file) = root.open(name, Links::Inside, &|_| true, Disk::Wait).unwrap() else { panic!() };
            let (entry, _) = Entry::of(name, None, false, None, Raw { file, bytes: Some(data.clone()) });
            let Opened::File(held_file) = root.open(name, Links::Inside, &|_| true, Disk::Wait).unwrap() else { panic!() };
            let sheaf = Rc::new(Sheaf { plain: entry.clone(), packed: Vec::new() });
            known.insert(0, name, Slot { looked: now, verified: Verified::default(), sheaf }, vec![Some(held_file)]);
            newest = Some(entry);
        }
        assert!(newest.unwrap().open().is_some(), "newest entry keeps its open file after rotation");
        assert_eq!((known.young.open, known.old.open), (1, 2));
        let _ = fs::remove_dir_all(&dir);
    }
}
