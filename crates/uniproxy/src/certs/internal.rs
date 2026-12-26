//! `tls: internal`: certificates for names that no public authority knows, from one of this server's own
//! ([`Authority`]). They are good for a day and are made in the memory; the root, which clients have to trust,
//! stays in `tls.storage`.
//!
//! They are renewed a few at a time, each at a moment of its own, however many there are. The clock may be set
//! meanwhile: what is not good by the time that it shows then is made again, and nothing is made while it cannot
//! be right.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_acme::{Authority, clock_may_be_right, root_in};
use uniproxy_config::Config;
use uniproxy_io::file::make_dir_for;
use uniproxy_rt::{self as rt, note};
use uniproxy_tls::{ListenerCerts, ServedCerts};

use super::acme::default_storage;
use super::files::Files;

/// Below `tls.storage`: no section of `acme` and no certificate has a name that begins like this.
const DIR: &str = "_internal";
/// How often the task looks for what is due.
const TICK: Duration = Duration::from_secs(60);
/// The same while there is no authority yet: nobody is served before.
const SOON: Duration = Duration::from_secs(5);
/// Another process that makes the same files at the start needs less than this.
const LOCK_WAIT: Duration = Duration::from_secs(10);
/// The certificates that are made before the thread does something else: it has the admin endpoint too.
const AT_ONCE: usize = 20;
/// Of all sites, one in so many may get another certificate at the same tick, as long as the one that it has is
/// good for some time: a clock that jumps has them all due at once.
const PART: usize = 100;
/// Whoever has less time than this, in seconds, does not wait.
const URGENT: i64 = 3600;
/// What goes on failing is told of once in this time.
const TELL_EVERY: i64 = 3600;
/// The operator hears so long before that the root ends: clients have to get another one in time.
const ROOT_WARNING: i64 = 365 * 24 * 3600;

const CLOCK: &str = "the clock of this machine is years behind: the sites get their certificates when it is right";

/// The certificate of the root in PEM, as soon as it is known.
pub(crate) type Root = Arc<OnceLock<String>>;

/// The sites with `tls: internal`, and who signs for them.
pub(crate) struct Internal {
    storage: PathBuf,
    label: String,
    sites: Vec<Site>,
    certs: Arc<ServedCerts>,
    root: Root,
    /// `None`: before [`begin`](Internal::begin), or it has failed.
    authority: Option<Authority>,
    /// When the operator last heard of something that goes wrong.
    told: i64,
}

struct Site {
    host: String,
    /// The listeners that serve it.
    on: Vec<ListenerCerts>,
    has: Option<Has>,
}

/// What is known of the certificate of a site, in seconds since the epoch.
#[derive(Clone, Copy)]
struct Has {
    begins: i64,
    ends: i64,
    /// When it is time for the next one.
    due: i64,
}

impl Site {
    /// If it needs another certificate: for how long the one it has is still good. `best`: until when a new one
    /// would be good. (One that is no better is not made.)
    fn needs(&self, now: i64, best: i64) -> Option<i64> {
        match self.has {
            Some(has) if now >= has.begins && (now < has.due || best <= has.ends) => None,
            Some(has) if now >= has.begins => Some((has.ends - now).max(0)),
            _ => Some(0),
        }
    }
}

/// Where the authority of `config` has its files.
fn storage(config: &Config, files: Files<'_>) -> PathBuf {
    files.path(&config.tls.storage.clone().unwrap_or_else(default_storage))
}

/// The root for `uniproxy --ca-cert`, in PEM. It is only read: the proxy makes it, as the user that it runs as.
pub(crate) fn root_of(config: &Config, dir: Option<&Path>) -> Result<String, String> {
    let inside = storage(config, Files::of(dir)).join(DIR);
    // (The process sees its files below `run.chroot`.)
    let path = match &config.run.chroot {
        Some(root) => root.join(inside.strip_prefix("/").unwrap_or(&inside)),
        None => inside,
    };
    let none = || format!("no root in {}: it is made when the proxy starts with a site that has tls: internal (the place is tls.storage)", path.display());
    root_in(&path).map_err(|e| e.to_string())?.ok_or_else(none)
}

fn seconds(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl Internal {
    /// For `hosts`, each with the place of its site among `listeners`; one that is at several has one
    /// certificate. Nothing is read or made yet: `--check` comes this far as well.
    pub(super) fn new(config: &Config, hosts: &[(String, usize)], listeners: &[Option<&ListenerCerts>], certs: Arc<ServedCerts>, files: Files<'_>) -> Internal {
        let label = config.run.node.clone().or_else(uniproxy_log::system_hostname).unwrap_or_else(|| "this server".into());
        let mut at: BTreeMap<&str, Vec<ListenerCerts>> = BTreeMap::new();
        for (host, on) in hosts {
            at.entry(host).or_default().extend(listeners.get(*on).copied().flatten().cloned());
        }
        let sites = at.into_iter().map(|(host, on)| Site { host: host.to_owned(), on, has: None }).collect();
        Internal { storage: storage(config, files), label, sites, certs, root: Root::default(), authority: None, told: 0 }
    }

    pub(crate) fn root(&self) -> Root {
        self.root.clone()
    }

    /// The directories, for the user that will write there (see `Acme::make_storage`).
    pub(crate) fn make_storage(&self, uid: Option<u32>, gid: Option<u32>) {
        for dir in [self.storage.clone(), self.storage.join(DIR)] {
            let _ = make_dir_for(&dir, uid, gid);
        }
    }

    /// Finds or makes the authority and gives every site its certificate. By then the process is the user that
    /// it stays: the files are his, and nobody has served anybody yet.
    pub(crate) fn begin(&mut self, now: SystemTime) -> Result<(), String> {
        if !clock_may_be_right(now) {
            note!("warning: tls: internal: {CLOCK}");
            return Ok(());
        }
        self.open(now, LOCK_WAIT)?;
        let all: Vec<usize> = (0..self.sites.len()).collect();
        let made = self.issue(&all, now);
        self.certs.publish();
        made
    }

    fn open(&mut self, now: SystemTime, wait: Duration) -> Result<(), String> {
        let dir = self.storage.join(DIR);
        let is_new = matches!(root_in(&dir), Ok(None));
        let authority = Authority::open(&dir, &self.label, now, wait).map_err(|e| {
            format!("tls: internal: {e}. The directory {} must belong to the user that the proxy runs as; another one can be given in tls.storage", dir.display())
        })?;
        if is_new {
            note!("tls: internal: this server has a root certificate of its own now, in {}: clients trust the sites when they have it (uniproxy --ca-cert prints it)", dir.display());
        }
        let (begins, ends) = authority.root_lives();
        if ends - seconds(now) < ROOT_WARNING {
            note!("warning: tls: internal: the root certificate ends in less than a year: remove it from {} to get a new one, and give that to the clients", dir.display());
        }
        if begins > seconds(now) {
            note!("warning: tls: internal: by the clock of this machine the root certificate in {} is not valid yet, and clients may refuse it: the clock is behind, or it was ahead when the root was made", dir.display());
        }
        let _ = self.root.set(authority.root().to_owned());
        self.authority = Some(authority);
        Ok(())
    }

    /// The sites that get another certificate now, those with the least time first. The others that are due have
    /// time to wait for the next tick.
    fn due(&self, now: SystemTime) -> Vec<usize> {
        let Some(best) = self.authority.as_ref().map(|a| a.good_until(now)) else { return Vec::new() };
        let mut due: Vec<(i64, usize)> = self.sites.iter().enumerate().filter_map(|(i, s)| Some((s.needs(seconds(now), best)?, i))).collect();
        due.sort_unstable();
        let urgent = due.partition_point(|(left, _)| *left < URGENT);
        due.truncate(urgent.max(AT_ONCE).max(self.sites.len() / PART));
        due.into_iter().map(|(_, i)| i).collect()
    }

    /// Makes a certificate for each of the sites `which`, to be served after the next `publish`. A site that gets
    /// none keeps the others from nothing: returned is the first error.
    fn issue(&mut self, which: &[usize], now: SystemTime) -> Result<(), String> {
        let Some(authority) = &self.authority else { return Ok(()) };
        let all = self.sites.len() as i64;
        let mut done = Ok(());
        for &i in which {
            let site = &mut self.sites[i];
            let made = authority.issue(&site.host, now).map_err(|e| format!("tls: internal: {e}")).and_then(|leaf| {
                // Under the name of the site: the next one takes the place of this one.
                let name = format!("internal:{}", site.host);
                let served = site.on.iter().try_for_each(|certs| certs.add(&name, leaf.chain.as_bytes(), leaf.key.as_bytes(), std::slice::from_ref(&site.host)).map(drop));
                served.map(|()| leaf).map_err(|e| format!("tls: internal: {}: {e}", site.host))
            });
            match made {
                Ok(leaf) => {
                    // Each has a moment of its own in the second half of the time until then: all have begun together.
                    let early = (leaf.renew_at - seconds(now)).max(0) / 2 * i as i64 / all;
                    site.has = Some(Has { begins: leaf.begins, ends: leaf.ends, due: leaf.renew_at - early });
                }
                Err(e) => done = done.and(Err(e)),
            }
        }
        done
    }

    /// Renews what is due, for as long as the process runs. (Not on a thread that serves clients: it reads and
    /// writes files.)
    pub(crate) async fn run(mut self) {
        loop {
            rt::sleep(if self.authority.is_none() { SOON } else { TICK }).await;
            let now = SystemTime::now();
            if let Err(e) = self.renew(now).await {
                let now = seconds(now);
                // (The clock may have been set back since.)
                if !(self.told..self.told.saturating_add(TELL_EVERY)).contains(&now) {
                    self.told = now;
                    note!("warning: {e}");
                }
            }
        }
    }

    async fn renew(&mut self, now: SystemTime) -> Result<(), String> {
        if !clock_may_be_right(now) {
            return Err(format!("tls: internal: {CLOCK}"));
        }
        let refreshed = match &mut self.authority {
            // The clock was wrong until now, or it has failed after a crash, when nothing may keep the process
            // from serving.
            None => self.open(now, Duration::ZERO),
            Some(authority) => authority.refresh(now).map_err(|e| format!("tls: internal: no new intermediate certificate: {e}")),
        };
        // (Without a new one the old one goes on signing, as long as it can.)
        let due = self.due(now);
        // Whoever publishes goes through all of them, so that this is not done for every few.
        let many = AT_ONCE.max(self.sites.len() / 10);
        let (mut made, mut waiting) = (Ok(()), 0);
        for some in due.chunks(AT_ONCE) {
            made = made.and(self.issue(some, now));
            waiting += some.len();
            if waiting >= many {
                self.certs.publish();
                waiting = 0;
            }
            rt::yield_now().await;
        }
        if waiting > 0 {
            self.certs.publish();
        }
        refreshed.and(made)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniproxy_tls::{Certs, SignatureScheme};

    const HOUR: Duration = Duration::from_secs(3600);
    const DAY: Duration = Duration::from_secs(24 * 3600);
    /// 2026-12-26.
    const NOW: Duration = Duration::from_secs(1_798_243_200);

    /// `n` sites in a directory of the test's own, with a clock that the test sets.
    struct Bench {
        dir: PathBuf,
        config: Config,
        certs: ListenerCerts,
        other: ListenerCerts,
        ours: Internal,
    }

    impl Bench {
        /// Those of the first hundred are at another address as well.
        fn new(tag: &str, n: usize) -> Bench {
            let dir = std::env::temp_dir().join(format!("uniproxy-internal-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Bench::at(dir, n, &[])
        }

        fn at(dir: PathBuf, n: usize, more: &[&str]) -> Bench {
            let more = more.iter().map(|host| ((*host).to_owned(), 0));
            let hosts: Vec<(String, usize)> = (0..n).map(|i| (i, 0)).chain((0..n.min(100)).map(|i| (i, 1))).map(|(i, on)| (format!("s{i}.internal"), on)).chain(more).collect();
            let text = format!("tls: {{ storage: \"{}\" }}\nsites:\n  s0.internal: {{ to: 1.2.3.4:80, tls: internal }}\n", dir.display());
            let config = uniproxy_config::from_yaml(&text, "t.yaml").unwrap();
            let all = Arc::new(ServedCerts::default());
            let (certs, other) = (all.listener(), all.listener());
            let ours = Internal::new(&config, &hosts, &[Some(&certs), Some(&other)], all, Files::of(None));
            Bench { dir, config, certs, other, ours }
        }

        /// The certificates that clients of the sites are shown now.
        fn shown(&self) -> Vec<Vec<u8>> {
            let of = |s: &Site| self.certs.resolver().choose(Some(&s.host), &[SignatureScheme::ECDSA_NISTP256_SHA256]).expect("a certificate").cert[0].to_vec();
            self.ours.sites.iter().map(of).collect()
        }

        /// The least time, in seconds, that a certificate is good for by the clock `now`. Below zero: there is
        /// one that is not good.
        fn least(&self, now: Duration) -> i64 {
            let now = now.as_secs() as i64;
            let left = |s: &Site| s.has.filter(|has| has.begins <= now).map_or(-1, |has| has.ends - now);
            self.ours.sites.iter().map(left).min().unwrap()
        }

        /// One tick of the clock at `now`, and how many certificates came of it.
        async fn tick(&mut self, now: Duration) -> Result<usize, String> {
            let before: Vec<_> = self.ours.sites.iter().map(|s| s.has.map(|has| has.begins)).collect();
            let done = self.ours.renew(UNIX_EPOCH + now).await;
            let made = self.ours.sites.iter().zip(before).filter(|(s, before)| s.has.map(|has| has.begins) != *before).count();
            done.map(|()| made)
        }
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn the_sites_get_new_certificates_while_the_process_runs() {
        let mut b = Bench::new("renewed", 250);
        assert!(!b.dir.exists(), "nothing is made before it begins");
        assert!(root_of(&b.config, None).unwrap_err().contains("_internal"));
        b.ours.begin(UNIX_EPOCH + NOW).unwrap();
        let first = b.shown();
        let there = |i: u32| b.other.resolver().choose(Some(&format!("s{i}.internal")), &[SignatureScheme::ECDSA_NISTP256_SHA256]);
        assert!(first.contains(&there(99).expect("a certificate").cert[0].to_vec()), "the same one at both");
        assert!(there(100).is_none(), "it is not for this address");
        assert_eq!(Some(root_of(&b.config, None).unwrap()), b.ours.root().get().cloned());
        rt::block_on(async {
            assert_eq!(b.tick(NOW + 7 * HOUR).await, Ok(0));
            assert_eq!(b.shown(), first, "there is time");
            assert_eq!(b.tick(NOW + 25 * HOUR).await, Ok(250));
            let second = b.shown();
            assert!(second.iter().all(|c| !first.contains(c)));
            // The intermediate is not found any more, and there is no place for another one. The sites go on
            // with what there is.
            std::fs::remove_dir_all(&b.dir).unwrap();
            std::fs::write(&b.dir, "in the way").unwrap();
            let error = b.tick(NOW + 70 * DAY).await.unwrap_err();
            assert!(error.contains("no new intermediate"), "{error}");
            assert!(b.shown().iter().all(|c| !second.contains(c)));
            assert!(b.least(NOW + 70 * DAY) > 0);
            std::fs::remove_file(&b.dir).unwrap();
        });
    }

    /// For days, minute by minute: every site has a certificate with hours left, and they never come together,
    /// though all have begun together.
    #[test]
    fn each_certificate_is_renewed_in_time_and_at_a_moment_of_its_own() {
        let mut b = Bench::new("spread", 300);
        b.ours.begin(UNIX_EPOCH + NOW).unwrap();
        rt::block_on(async {
            let mut all = 0;
            for minute in 1..=60 * 48 {
                let now = NOW + TICK * minute;
                let made = b.tick(now).await.unwrap();
                all += made;
                assert!(made <= 6, "{made} in minute {minute}");
                assert!(b.least(now) > 7 * 3600, "minute {minute}");
            }
            assert!((600..=1800).contains(&all), "{all}");
        });
    }

    /// Ten thousand of them: a few for every tick, also when the clock has jumped, as long as they have time.
    #[test]
    fn many_sites_are_a_little_work_each_minute() {
        let mut b = Bench::new("many", 10_000);
        b.ours.begin(UNIX_EPOCH + NOW).unwrap();
        rt::block_on(async {
            // (Before the first of these minutes there is time for all.)
            let mut some = 0;
            for minute in 469..=530 {
                let made = b.tick(NOW + TICK * minute).await.unwrap();
                assert!(made <= 30, "{made} in minute {minute}");
                some += made;
            }
            assert!(some > 1000, "{some}");
            assert_eq!(b.tick(NOW + 17 * HOUR).await, Ok(100));
            assert_eq!(b.tick(NOW + 5 * DAY).await, Ok(10_000), "nobody waits who has none that is good");
            assert!(b.least(NOW + 5 * DAY) == 24 * 3600);
        });
    }

    /// The clock is set forward and back, by hours and by years.
    #[test]
    fn a_clock_that_jumps_leaves_no_site_with_a_certificate_that_is_not_good() {
        let mut b = Bench::new("jumps", 130);
        b.ours.begin(UNIX_EPOCH + NOW).unwrap();
        rt::block_on(async {
            // The most of them are due and have hours: some wait for the next tick, and none for long.
            let now = NOW + 16 * HOUR;
            assert_eq!(b.tick(now).await, Ok(AT_ONCE));
            for minute in 1..=6 {
                assert!(b.tick(now + TICK * minute).await.unwrap() <= AT_ONCE);
            }
            assert!(b.least(now) > 23 * 3600);
            for now in [NOW + 30 * HOUR + DAY, NOW + 40 * DAY, NOW + 1000 * DAY, NOW, NOW - 90 * DAY, NOW + DAY] {
                assert_eq!(b.tick(now).await, Ok(130), "{now:?}");
                assert!(b.least(now) >= 24 * 3600, "{now:?}");
                assert_eq!(b.tick(now + TICK).await, Ok(0), "once is enough");
            }
            // A time that cannot be: nothing is made by it.
            let shown = b.shown();
            assert!(b.tick(HOUR).await.unwrap_err().contains("clock"));
            assert_eq!(b.shown(), shown);
        });
    }

    #[test]
    fn a_clock_that_is_wrong_at_the_start_holds_up_nobody() {
        let mut b = Bench::new("asleep", 30);
        b.ours.begin(UNIX_EPOCH + HOUR).unwrap();
        assert!(!b.certs.serves_any() && !b.dir.exists());
        rt::block_on(async {
            assert!(b.tick(HOUR + SOON).await.is_err());
            assert_eq!(b.tick(NOW).await, Ok(30));
            assert_eq!(b.shown().len(), 30);
            assert!(b.ours.root().get().is_some());
        });
    }

    /// The last minutes of the root: nothing better can be made, so that nothing is made again and again.
    #[test]
    fn at_the_end_of_the_authority_the_sites_keep_what_they_have() {
        let mut b = Bench::new("ends", 1);
        b.ours.begin(UNIX_EPOCH + NOW).unwrap();
        let end = Duration::from_secs(b.ours.authority.as_ref().unwrap().root_lives().1 as u64);
        let mut b = Bench::at(b.dir.clone(), 130, &[]);
        b.ours.begin(UNIX_EPOCH + end - TICK * 20).unwrap();
        let shown = b.shown();
        assert_eq!(b.least(end - TICK * 20), 20 * 60);
        rt::block_on(async {
            for left in 1..20 {
                assert_eq!(b.tick(end - TICK * left).await, Ok(0));
            }
            assert!(b.tick(end + HOUR).await.unwrap_err().contains("no longer valid"));
        });
        assert_eq!(b.shown(), shown);
    }

    /// The thread has others to look after.
    #[test]
    fn whoever_else_is_on_the_thread_has_his_turn_meanwhile() {
        let mut b = Bench::new("turns", 200);
        b.ours.begin(UNIX_EPOCH + NOW).unwrap();
        rt::block_on(async {
            let turns = std::rc::Rc::new(std::cell::Cell::new(0));
            let mine = turns.clone();
            rt::spawn(async move {
                loop {
                    mine.set(mine.get() + 1);
                    rt::yield_now().await;
                }
            });
            assert_eq!(b.tick(NOW + 5 * DAY).await, Ok(200));
            assert!(turns.get() >= 200 / AT_ONCE - 1, "{}", turns.get());
        });
    }

    #[test]
    fn a_site_that_gets_no_certificate_does_not_keep_the_others_from_theirs() {
        let dir = std::env::temp_dir().join(format!("uniproxy-internal-one-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut b = Bench::at(dir, 40, &["a.\u{fc}.internal"]);
        assert!(b.ours.begin(UNIX_EPOCH + NOW).unwrap_err().contains("a.\u{fc}.internal"));
        rt::block_on(async {
            assert!(b.tick(NOW + 2 * DAY).await.is_err());
        });
        let good = b.ours.sites.iter().filter(|s| s.has.is_some_and(|has| has.ends == (NOW + 3 * DAY).as_secs() as i64));
        assert_eq!(good.count(), 40);
    }
}
