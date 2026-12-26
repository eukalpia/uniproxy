//! Gets the certificates that clients wait for, renews those that are used, and lets the others go. Runs on the thread
//! of the other ACME tasks; what reads the disk for long does so beside it.
//!
//! For a name: what is on the disk is served. If there is nothing, the service of the operator is asked (`ask`), then the
//! bounds, then the authority. Several processes may be at it for a while, during a reload: a lock beside the
//! certificate sees to it that there is one order.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use uniproxy_config::model::AcmeChallengeType;
use uniproxy_acme::{Answer, Ask, Request, expiry_and_renewal, pair_paths};
use uniproxy_io::file;
use uniproxy_rt::{self as rt, note};
use uniproxy_tls::CertStore;

use super::super::acme::{Plan, Runner, age, now_secs, read_pem, retry_pause, roots};
use super::super::renewals::TOO_NEW;
use super::{Kept, Shared, Wanted};

/// Below the storage of a section: no certificate and no section has a name that begins like this.
pub(super) const DIR: &str = "_on_demand";
const LOCK: &str = "order.lock";
/// Names that are asked about at the same time.
const ASKS: usize = 32;
/// How often it is looked for what is due.
const TICK: Duration = Duration::from_secs(60);
/// Certificates whose authority is asked in one go when to renew them.
const QUESTIONS: usize = 50;
/// After something that is not the fault of the name: a service that does not answer, a bound that is reached.
const SOON: Duration = Duration::from_secs(10);
const LATER: Duration = Duration::from_secs(60);
/// Another process that orders the same certificate is waited for so long.
const OTHER_PROCESS: Duration = Duration::from_secs(600);
/// How often what is not used any more is looked for on the disk.
const CLEAN: Duration = Duration::from_secs(24 * 3600);
/// One and the same trouble is told once in this time.
const TELL_EVERY: Duration = Duration::from_secs(60);

/// What the thread of the ACME tasks gets.
pub(in crate::certs) struct Engine {
    pub shared: Arc<Shared>,
    pub heard: rt::Receiver<()>,
    /// Without orders of their own, in the order of [`Shared::sources`].
    pub plans: Vec<Plan>,
}

impl Engine {
    /// Runs for as long as the process does.
    pub async fn run(self, runner: Rc<Runner>) {
        let Engine { shared, heard, plans } = self;
        let ask = match roots().and_then(|roots| Ask::new(&shared.settings.ask, roots)) {
            Ok(ask) => ask,
            Err(e) => return note!("warning: tls.on_demand: {e}: no certificate is got on demand"),
        };
        let per_hour = shared.settings.per_hour;
        let work = Rc::new(Work { shared, plans, ask, runner, asking: Cell::new(0), orders: Cell::new(0), count: Cell::new(0), budget: Budget::new(per_hour), told: RefCell::default() });
        work.look_around().await;
        rt::spawn(work.clone().tend());
        loop {
            work.take();
            if heard.recv().await.is_none() {
                return;
            }
        }
    }
}

struct Work {
    shared: Arc<Shared>,
    plans: Vec<Plan>,
    ask: Ask,
    runner: Rc<Runner>,
    asking: Cell<usize>,
    orders: Cell<u32>,
    /// Certificates on the disk.
    count: Cell<u32>,
    budget: Budget,
    /// What was told last, and when.
    told: RefCell<Vec<(&'static str, Instant)>>,
}

/// Orders in a time: a full hour's share at most at once, and it fills up again evenly.
struct Budget {
    most: f64,
    left: Cell<f64>,
    since: Cell<Instant>,
}

impl Budget {
    fn new(per_hour: u32) -> Budget {
        Budget { most: f64::from(per_hour), left: Cell::new(f64::from(per_hour)), since: Cell::new(Instant::now()) }
    }

    fn take(&self, now: Instant) -> bool {
        let passed = now.saturating_duration_since(self.since.replace(now)).as_secs_f64();
        let left = (self.left.get() + passed * self.most / 3600.0).min(self.most);
        let may = left >= 1.0;
        self.left.set(if may { left - 1.0 } else { left });
        may
    }

    fn give_back(&self, n: u32) {
        self.left.set((self.left.get() + f64::from(n)).min(self.most));
    }

    fn is_spent(&self, n: u32) {
        self.left.set((self.left.get() - f64::from(n)).max(0.0));
    }
}

/// Counts one up, until this is dropped.
struct One<'a, T: Copy + std::ops::Sub<Output = T>>(&'a Cell<T>, T);

impl<T: Copy + std::ops::Sub<Output = T>> Drop for One<'_, T> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - self.1);
    }
}

/// A name that is worked on. Whoever waits for it goes on when this is dropped, however that comes about.
struct UnderWay<'a>(&'a Shared, &'a str);

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        self.0.done(self.1);
    }
}

/// What a look at the disk has found.
enum Stored {
    /// The chain and the key, PEM, and how old they are.
    Pair(Vec<u8>, Vec<u8>, Duration),
    Nothing,
    Trouble(String),
}

fn read_stored(dir: &Path) -> Stored {
    let (cert, key) = pair_paths(dir);
    match (read_pem(&cert), read_pem(&key)) {
        (Ok(chain), Ok(key)) => Stored::Pair(chain, key, age(&cert)),
        (Err(e), _) | (_, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Stored::Nothing,
        (Err(e), _) | (_, Err(e)) => Stored::Trouble(format!("{}: {e}", cert.display())),
    }
}

/// The right to order the certificate in `dir`, for all processes. `None`: another one has it.
fn lock(dir: &Path) -> std::io::Result<Option<File>> {
    file::create_dir_all_no_follow(dir)?;
    let held = file::open_append_no_follow(&dir.join(LOCK), 0o600, false)?;
    match held.try_lock() {
        Ok(()) => Ok(Some(held)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Removes the directory of `name` with all that an order writes. One that runs is left alone.
fn remove(dir: &Path, name: &str) -> bool {
    let own = dir.join(name);
    let Ok(Some(_lock)) = lock(&own) else { return false };
    let Ok(entries) = std::fs::read_dir(&own) else { return false };
    for e in entries.flatten() {
        let entry = e.file_name();
        let Some(entry) = entry.to_str() else { continue };
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = file::remove_subdir_files_no_follow(&own, entry, &["cert.pem", "key.pem"]);
        }
    }
    file::remove_subdir_files_no_follow(dir, name, &["current", LOCK]).is_ok()
}

/// How many certificates there are in `dirs`, and how many of them are of the last hour.
fn count(dirs: &BTreeSet<PathBuf>) -> (u32, u32) {
    let hour = Duration::from_secs(3600);
    let entries = dirs.iter().filter_map(|d| std::fs::read_dir(d).ok()).flatten().flatten();
    entries.filter_map(|e| std::fs::symlink_metadata(e.path().join("current")).ok()).fold((0u32, 0u32), |(all, new), m| {
        let is_new = m.modified().ok().and_then(|t| t.elapsed().ok()).is_none_or(|age| age < hour);
        (all.saturating_add(1), new.saturating_add(u32::from(is_new)))
    })
}

impl Work {
    /// The service of the operator, for a message: there may be a key behind the question mark.
    fn panel(&self) -> &str {
        self.shared.settings.ask.split('?').next().unwrap_or_default()
    }

    fn dir(&self, source: usize) -> PathBuf {
        self.plans[source].storage.join(DIR)
    }

    /// Tells the operator of `what`, a trouble of the kind `kind`, unless he has just heard of one like it.
    fn tell(&self, kind: &'static str, what: &str) {
        let mut told = self.told.borrow_mut();
        told.retain(|(_, at)| at.elapsed() < TELL_EVERY);
        if !told.iter().any(|(k, _)| *k == kind) {
            told.push((kind, Instant::now()));
            note!("warning: tls.on_demand: {what}");
        }
    }

    /// How many certificates there are on the disk, and how many orders the last hour has seen: a restart does not give
    /// a new hour.
    async fn look_around(&self) {
        let dirs = self.dirs();
        if let Some((all, new)) = rt::aside(move || count(&dirs)).await {
            self.count.set(all);
            self.budget.is_spent(new);
        }
    }

    fn dirs(&self) -> BTreeSet<PathBuf> {
        (0..self.plans.len()).map(|i| self.dir(i)).collect()
    }

    /// Takes names out of the line, as many as may be asked about.
    fn take(self: &Rc<Self>) {
        for name in self.shared.take_by_hand() {
            if let Some(kept) = self.shared.kept(&name).filter(|_| self.shared.begin(&name)) {
                rt::spawn(self.clone().renew(name, kept));
            }
        }
        while self.asking.get() < ASKS
            && let Some(wanted) = self.shared.next()
        {
            self.asking.set(self.asking.get() + 1);
            let work = self.clone();
            rt::spawn(async move { work.serve(wanted).await });
        }
    }

    /// Gets the certificate for a name that somebody waits for.
    async fn serve(self: Rc<Self>, wanted: Wanted) {
        let Wanted { name, source, .. } = &wanted;
        let _under_way = UnderWay(&self.shared, name);
        let may = {
            let _asking = One(&self.asking, 1);
            match self.load(name, *source, now_secs()).await {
                Ok(true) => false,
                Ok(false) => self.is_allowed(name).await,
                Err(e) => {
                    self.tell("storage", &e);
                    self.shared.refuse(name, LATER);
                    false
                }
            }
        };
        // (There is room for another one.)
        self.take();
        if may {
            self.order(name, *source, None).await;
        }
    }

    /// Serves what is on the disk for `name`. `false`: there is nothing that is good.
    async fn load(&self, name: &str, source: usize, used: i64) -> Result<bool, String> {
        let dir = self.dir(source).join(name);
        let stored = rt::aside(move || read_stored(&dir)).await.ok_or("no thread to read a certificate")?;
        let (chain, key, age) = match stored {
            Stored::Pair(chain, key, age) => (chain, key, age),
            Stored::Nothing => return Ok(false),
            Stored::Trouble(e) => return Err(e),
        };
        let Some((expires, _)) = expiry_and_renewal(&chain).filter(|(expires, _)| *expires > now_secs()) else { return Ok(false) };
        let Ok(certs) = CertStore::from_pem(&chain, &key) else { return Ok(false) };
        let kept = Kept::new(certs, &chain, expires, used, source);
        kept.due.store(self.runner.renewals(&self.plans[source]).due(&kept.leaf).unwrap_or(0), Ordering::Relaxed);
        if let Some(rest) = TOO_NEW.checked_sub(age) {
            kept.ask_again.store(now_secs() + rest.as_secs() as i64 + 1, Ordering::Relaxed);
        }
        self.shared.keep(name, kept);
        Ok(true)
    }

    /// Whether the service of the operator says that `name` may have a certificate. A "no" is remembered.
    async fn is_allowed(&self, name: &str) -> bool {
        match self.ask.about(name).await {
            Answer::Yes => return true,
            Answer::No => self.shared.refuse(name, self.shared.settings.refused),
            Answer::Unknown(why) => {
                self.tell("ask", &format!("{} does not say whether {name} may have a certificate, so it gets none: {why}", self.panel()));
                self.shared.refuse(name, SOON.min(self.shared.settings.refused));
            }
        }
        false
    }

    /// Orders a certificate for `name`, which is allowed to have one. `old`: the one that it takes the place of.
    async fn order(&self, name: &str, source: usize, old: Option<&Kept>) {
        let settings = &self.shared.settings;
        if old.is_none() {
            if self.count.get() >= settings.names {
                self.tell("names", &format!("{name} gets no certificate: there are {} already (names)", settings.names));
                return self.shared.refuse(name, LATER);
            }
            if !self.budget.take(Instant::now()) {
                self.tell("per_hour", &format!("{name} gets no certificate now: {} were ordered in an hour (per_hour)", settings.per_hour));
                return self.shared.refuse(name, LATER);
            }
        }
        while self.orders.get() >= settings.at_once {
            rt::sleep(Duration::from_millis(100)).await;
        }
        self.orders.set(self.orders.get() + 1);
        let _slot = One(&self.orders, 1);
        let dir = self.dir(source).join(name);
        let (lock, waited) = match self.lock(&dir).await {
            Ok(got) => got,
            Err(e) => {
                self.tell("storage", &format!("{name} gets no certificate: {e}"));
                return self.shared.refuse(name, LATER);
            }
        };
        let used = old.map_or_else(now_secs, Kept::last_used);
        // (One that has ended has its place already.)
        let is_new = std::fs::symlink_metadata(dir.join("current")).is_err();
        // The other process has got it.
        if waited && self.load(name, source, used).await.unwrap_or(false) {
            self.budget.give_back(u32::from(old.is_none()));
            return;
        }
        let plan = &self.plans[source];
        let provider = self.shared.sources[source].provider.clone();
        let replaces = old.and_then(|k| self.runner.renewals(plan).replaced(&k.leaf));
        let request = Request { cert: name.to_owned(), names: vec![name.to_owned()], provider: None, replaces };
        let is_asked_here = provider.is_none() && plan.settings.challenge != AcmeChallengeType::Dns01;
        let order = self.runner.order(plan, request, provider.as_deref(), Some(self.dir(source)));
        // The authority looks for its answer at our ports, and those belong to the next process when this one has been
        // told to end: that one may order at once.
        let ordered = if is_asked_here { rt::until_shutdown(std::pin::pin!(order)).await } else { Some(order.await) };
        drop(lock);
        let Some(ordered) = ordered else { return self.wait_for_successor(name, source, used).await };
        match ordered {
            Ok(()) => {
                note!("acme: certificate for {name} issued on demand");
                self.shared.succeeded(name);
                self.count.set(self.count.get().saturating_add(u32::from(is_new)));
                if let Err(e) = self.load(name, source, used).await {
                    self.tell("storage", &e);
                }
            }
            Err(e) => {
                let mut pause = Duration::ZERO;
                let n = self.shared.failed(name, |n| {
                    pause = retry_pause(n);
                    pause
                });
                note!("acme: {name}: no certificate on demand ({n} in a row, the next attempt is in {} min): {e}", pause.as_secs() / 60);
                if old.is_none() {
                    let (all, name) = (self.dir(source), name.to_owned());
                    if rt::aside(move || remove(&all, &name)).await == Some(true) && !is_new {
                        self.count.set(self.count.get().saturating_sub(1));
                    }
                }
            }
        }
    }

    /// Clients of this process may still wait: they get what the process after it orders, if somebody asks there.
    async fn wait_for_successor(&self, name: &str, source: usize, used: i64) {
        let until = Instant::now() + self.shared.settings.wait;
        while Instant::now() < until && !self.load(name, source, used).await.unwrap_or(false) {
            rt::sleep(Duration::from_millis(300)).await;
        }
    }

    /// The lock of `dir`, and whether another process had it before.
    async fn lock(&self, dir: &Path) -> Result<(File, bool), String> {
        let until = Instant::now() + OTHER_PROCESS;
        let mut waited = false;
        loop {
            match lock(dir) {
                Ok(Some(held)) => return Ok((held, waited)),
                Ok(None) if Instant::now() < until => waited = true,
                Ok(None) => return Err("another process has been ordering it all the time".into()),
                Err(e) => return Err(format!("{}: {e}", dir.display())),
            }
            rt::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Renews `kept`, if its name may still have a certificate: the customer may have gone.
    async fn renew(self: Rc<Self>, name: String, kept: Arc<Kept>) {
        let _under_way = UnderWay(&self.shared, &name);
        match self.ask.about(&name).await {
            Answer::Yes => self.order(&name, kept.source, Some(&kept)).await,
            Answer::No => {
                note!("acme: {name} may not have a certificate any more ({}): the last one is not renewed", self.panel());
                kept.due.store(i64::MAX, Ordering::Relaxed);
            }
            Answer::Unknown(why) => {
                self.tell("ask", &format!("{} does not say whether {name} may still have a certificate: {why}", self.panel()));
                kept.due.store(now_secs() + 600, Ordering::Relaxed);
            }
        }
    }

    /// Looks for what is due, again and again.
    async fn tend(self: Rc<Self>) {
        let mut cleaned = Instant::now();
        loop {
            rt::sleep(TICK).await;
            self.look_through(now_secs()).await;
            if cleaned.elapsed() >= CLEAN {
                cleaned = Instant::now();
                self.clean().await;
            }
        }
    }

    /// Renews what is due and used; what has ended is not served any more.
    async fn look_through(self: &Rc<Self>, now: i64) {
        // (What is due then is the business of the next process.)
        if rt::shutdown_requested() {
            return;
        }
        let unused = i64::try_from(self.shared.settings.unused.as_secs()).unwrap_or(i64::MAX);
        let mut questions = QUESTIONS;
        for (i, (name, kept)) in self.shared.all().into_iter().enumerate() {
            if i % 1000 == 999 {
                rt::yield_now().await;
            }
            if kept.expires <= now {
                self.shared.let_go(&name);
                continue;
            }
            // One that nobody wants is not worth an order. Whoever comes later gets a new one.
            if now.saturating_sub(kept.last_used()) >= unused {
                continue;
            }
            if questions > 0 && kept.ask_again.load(Ordering::Relaxed) <= now && kept.due.load(Ordering::Relaxed) != i64::MAX {
                questions -= 1;
                self.runner.ask_when(&self.plans[kept.source], &name, &kept).await;
            }
            if kept.due.load(Ordering::Relaxed) <= now && !self.shared.rests(&name) && self.shared.begin(&name) {
                rt::spawn(self.clone().renew(name, kept));
            }
        }
    }

    /// Removes the certificates that have ended from the disk. (Those that are used have been renewed long before.)
    async fn clean(&self) {
        let dirs = self.dirs();
        let cleaned = rt::aside(move || {
            let mut removed = 0;
            for dir in &dirs {
                let names = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
                for name in names {
                    let has_ended = match read_stored(&dir.join(&name)) {
                        Stored::Pair(chain, ..) => expiry_and_renewal(&chain).is_none_or(|(expires, _)| expires <= now_secs()),
                        // An order that a crash has ended.
                        Stored::Nothing => true,
                        Stored::Trouble(_) => false,
                    };
                    removed += u32::from(has_ended && remove(dir, &name));
                }
            }
            (removed, count(&dirs).0)
        });
        let Some((removed, left)) = cleaned.await else { return };
        self.count.set(left);
        if removed > 0 {
            note!("acme: {removed} certificate(s) on demand have ended unused, and are removed");
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Mutex;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            let d = std::env::temp_dir().canonicalize().unwrap().join(format!("uniproxy-on-demand-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }

        /// Puts a certificate for `name` there, that ends in the year `ends`.
        fn put(&self, name: &str, ends: i32) {
            let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(ends, 1, 1);
            let key = rcgen::KeyPair::generate().unwrap();
            let own = self.0.join(DIR).join(name);
            let pair = own.join("1-1-1");
            std::fs::create_dir_all(&pair).unwrap();
            std::fs::write(pair.join("cert.pem"), params.self_signed(&key).unwrap().pem()).unwrap();
            std::fs::write(pair.join("key.pem"), key.serialize_pem()).unwrap();
            std::os::unix::fs::symlink("1-1-1", own.join("current")).unwrap();
        }

        fn has(&self, name: &str) -> bool {
            self.0.join(DIR).join(name).exists()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A service that says no to everybody, and the names that it was asked about.
    fn panel() -> (String, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let asked = Arc::<Mutex<Vec<String>>>::default();
        let names = asked.clone();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut head = [0; 2048];
                let n = s.read(&mut head).unwrap_or(0);
                let head = String::from_utf8_lossy(&head[..n]).into_owned();
                names.lock().unwrap().push(head.split(['=', ' ']).nth(2).unwrap_or_default().to_owned());
                let _ = s.write_all(b"HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n");
            }
        });
        (url, asked)
    }

    fn work(dir: &Dir, ask: &str) -> Rc<Work> {
        let text = format!("tls: {{ on_demand: {{ ask: \"{ask}\", unused: 48h, names: 3 }} }}\nsites:\n  \"*\": {{ to: x:1, tls: on_demand }}\n");
        let config = uniproxy_config::from_yaml(&text, "t.yaml").unwrap();
        let (shared, _) = super::super::shared(&config).unwrap();
        let plan = Plan { name: "default".into(), orders: Vec::new(), storage: dir.0.clone(), settings: Default::default() };
        let ask = Ask::new(ask, uniproxy_acme::RootsChoice::WebPki).unwrap();
        Rc::new(Work { shared, plans: vec![plan], ask, runner: Runner::idle(), asking: Cell::new(0), orders: Cell::new(0), count: Cell::new(0), budget: Budget::new(90), told: RefCell::default() })
    }

    #[test]
    fn the_orders_of_an_hour_fill_up_evenly() {
        let b = Budget::new(60);
        let now = Instant::now();
        let taken = |at: u64, tries: usize| (0..tries).filter(|_| b.take(now + Duration::from_secs(at))).count();
        assert_eq!(taken(1, 100), 60);
        assert_eq!(taken(59, 100), 0);
        assert_eq!(taken(62, 100), 1);
        assert_eq!(taken(62 + 600, 100), 10);
        assert_eq!(taken(1_000_000, 100), 60, "no more than one hour's share");
        b.give_back(1);
        assert_eq!(taken(1_000_000, 100), 1);
        b.give_back(500);
        b.is_spent(58);
        assert_eq!(taken(1_000_000, 100), 2);
        b.is_spent(500);
        assert_eq!(taken(1_000_000 + 61, 100), 1);
    }

    #[test]
    fn one_process_at_a_time_orders_and_nobody_removes_what_another_one_orders() {
        let dir = Dir::new("lock");
        dir.put("a.example.org", 3000);
        let own = dir.0.join(DIR).join("a.example.org");
        let held = lock(&own).unwrap().expect("nobody has it");
        // (Locks are of open files: this is as another process sees it.)
        assert!(lock(&own).unwrap().is_none());
        assert!(!remove(&dir.0.join(DIR), "a.example.org") && dir.has("a.example.org"));
        drop(held);
        assert!(remove(&dir.0.join(DIR), "a.example.org") && !dir.has("a.example.org"));
    }

    #[test]
    fn what_is_on_the_disk_is_served_if_it_is_good() {
        let dir = Dir::new("load");
        let w = work(&dir, "http://127.0.0.1:1/");
        dir.put("a.example.org", 3000);
        dir.put("ended.example.org", 2001);
        dir.put("broken.example.org", 3000);
        std::fs::write(dir.0.join(DIR).join("broken.example.org/current/key.pem"), "no key").unwrap();
        rt::block_on(async {
            for (name, good) in [("a.example.org", true), ("ended.example.org", false), ("broken.example.org", false), ("none.example.org", false)] {
                assert_eq!(w.load(name, 0, 7).await, Ok(good), "{name}");
                assert_eq!(w.shared.kept(name).is_some(), good);
            }
            assert_eq!(w.shared.kept("a.example.org").unwrap().last_used(), 7);
            w.look_around().await;
        });
        assert_eq!(w.count.get(), 3);
        assert_eq!(w.budget.left.get().round(), 87.0, "they were made in this hour");
    }

    #[test]
    fn what_nobody_uses_is_not_renewed_and_goes_when_it_has_ended() {
        let dir = Dir::new("unused");
        let (url, asked) = panel();
        let w = work(&dir, &url);
        for name in ["used.example.org", "unused.example.org", "later.example.org", "ended.example.org", "running.example.org"] {
            dir.put(name, if name.starts_with("ended") { 2001 } else { 3000 });
        }
        rt::block_on(async {
            let now = now_secs();
            let used = |name: &str| if name.starts_with("unused") { now - 49 * 3600 } else { now - 47 * 3600 };
            for name in ["used.example.org", "unused.example.org", "later.example.org", "running.example.org"] {
                assert_eq!(w.load(name, 0, used(name)).await, Ok(true));
                let kept = w.shared.kept(name).unwrap();
                kept.ask_again.store(i64::MAX, Ordering::Relaxed);
                kept.due.store(if name.starts_with("later") { now + 10 } else { now }, Ordering::Relaxed);
            }
            assert!(w.shared.begin("running.example.org"), "an order for it runs");
            w.look_through(now).await;
            rt::sleep(Duration::from_millis(300)).await;
            assert_eq!(*asked.lock().unwrap(), ["used.example.org"]);
            // The name may not have one any more: that is final for this certificate, which is served to its end.
            assert_eq!(w.shared.kept("used.example.org").unwrap().due.load(Ordering::Relaxed), i64::MAX);
            w.look_through(now + 5).await;
            rt::sleep(Duration::from_millis(100)).await;
            assert_eq!(asked.lock().unwrap().len(), 1);

            std::fs::create_dir_all(dir.0.join(DIR).join("crashed.example.org")).unwrap();
            w.clean().await;
            assert!(!dir.has("ended.example.org") && dir.has("unused.example.org") && dir.has("used.example.org"));
            assert!(!dir.has("crashed.example.org"));
            assert_eq!(w.count.get(), 4);

            // In the year 3138.
            w.look_through(36_860_000_000).await;
            assert!(w.shared.all().is_empty());
        });
    }

    #[test]
    fn there_are_no_more_certificates_than_allowed() {
        let dir = Dir::new("names");
        let w = work(&dir, "http://127.0.0.1:1/");
        w.count.set(3);
        rt::block_on(async {
            w.order("a.example.org", 0, None).await;
        });
        assert!(!dir.has("a.example.org"), "nothing was begun");
        assert_eq!(w.budget.left.get(), 90.0);
        assert!(w.told.borrow().iter().any(|(kind, _)| *kind == "names"));
    }
}
