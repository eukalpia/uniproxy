//! `tls: internal`: certificates for names that no public authority knows, from one of this server's own
//! ([`Authority`]). They are good for a day and are made in the memory; the root, which clients have to trust,
//! stays in `tls.storage`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_acme::{Authority, root_in};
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
/// The certificates that are made before the thread does something else: it has the admin endpoint too.
const AT_ONCE: usize = 100;
/// What goes on failing is told of once in this time.
const TELL_EVERY: i64 = 3600;
/// The operator hears so long before that the root ends: clients have to get another one in time.
const ROOT_WARNING: i64 = 365 * 24 * 3600;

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
    /// When its next certificate is due, in seconds since the epoch.
    due: i64,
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
        let sites = at.into_iter().map(|(host, on)| Site { host: host.to_owned(), on, due: 0 }).collect();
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
        let dir = self.storage.join(DIR);
        let is_new = matches!(root_in(&dir), Ok(None));
        let authority = Authority::open(&dir, &self.label, now).map_err(|e| {
            format!("tls: internal: {e}. The directory {} must belong to the user that the proxy runs as; another one can be given in tls.storage", dir.display())
        })?;
        if is_new {
            note!("tls: internal: this server has a root certificate of its own now, in {}: clients trust the sites when they have it (uniproxy --ca-cert prints it)", dir.display());
        }
        if authority.root_ends() - seconds(now) < ROOT_WARNING {
            note!("warning: tls: internal: the root certificate ends in less than a year: remove it from {} to get a new one, and give that to the clients", dir.display());
        }
        let _ = self.root.set(authority.root().to_owned());
        self.authority = Some(authority);
        while self.issue(now)? {}
        Ok(())
    }

    /// Makes some of the certificates that are due, and serves them. `true`: there are more.
    fn issue(&mut self, now: SystemTime) -> Result<bool, String> {
        let Some(authority) = &self.authority else { return Ok(false) };
        let mut made = 0;
        for site in self.sites.iter_mut().filter(|s| s.due <= seconds(now)).take(AT_ONCE) {
            let leaf = authority.issue(&site.host, now).map_err(|e| format!("tls: internal: {e}"))?;
            // Under the name of the site: the next one takes the place of this one.
            let name = format!("internal:{}", site.host);
            let served = site.on.iter().try_for_each(|certs| certs.add(&name, leaf.chain.as_bytes(), leaf.key.as_bytes(), std::slice::from_ref(&site.host)).map(drop));
            served.map_err(|e| format!("tls: internal: {}: {e}", site.host))?;
            site.due = leaf.renew_at;
            made += 1;
        }
        if made > 0 {
            self.certs.publish();
        }
        Ok(made == AT_ONCE)
    }

    /// Renews what is due, for as long as the process runs. (Not on a thread that serves clients: it reads and
    /// writes files.)
    pub(crate) async fn run(mut self) {
        loop {
            rt::sleep(TICK).await;
            let now = SystemTime::now();
            if let Err(e) = self.renew(now).await {
                let now = seconds(now);
                if now.saturating_sub(self.told) >= TELL_EVERY {
                    self.told = now;
                    note!("warning: {e}");
                }
            }
        }
    }

    async fn renew(&mut self, now: SystemTime) -> Result<(), String> {
        let refreshed = match &mut self.authority {
            // It has failed after a crash, when nothing may keep the process from serving.
            None => self.begin(now),
            Some(authority) => authority.refresh(now).map_err(|e| format!("tls: internal: no new intermediate certificate: {e}")),
        };
        // (Without a new one the old one goes on signing, as long as it can.)
        while self.issue(now)? {
            rt::yield_now().await;
        }
        refreshed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniproxy_tls::{Certs, SignatureScheme};

    const HOUR: Duration = Duration::from_secs(3600);

    /// The certificates that clients of the sites are shown now.
    fn shown(certs: &ListenerCerts) -> Vec<Vec<u8>> {
        let of = |i| certs.resolver().choose(Some(&format!("s{i}.internal")), &[SignatureScheme::ECDSA_NISTP256_SHA256]);
        (0..250).map(|i| of(i).expect("a certificate").cert[0].to_vec()).collect()
    }

    #[test]
    fn the_sites_get_new_certificates_while_the_process_runs() {
        let dir = std::env::temp_dir().join(format!("uniproxy-internal-renewed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Those of the first hundred are at another address as well.
        let hosts: Vec<(String, usize)> = (0..250).map(|i| (i, 0)).chain((0..100).map(|i| (i, 1))).map(|(i, on)| (format!("s{i}.internal"), on)).collect();
        let text = format!("tls: {{ storage: \"{}\" }}\nsites:\n  s0.internal: {{ to: 1.2.3.4:80, tls: internal }}\n", dir.display());
        let config = uniproxy_config::from_yaml(&text, "t.yaml").unwrap();
        let all = Arc::new(ServedCerts::default());
        let (certs, other) = (all.listener(), all.listener());
        let mut ours = Internal::new(&config, &hosts, &[Some(&certs), Some(&other)], all, Files::of(None));
        assert!(!dir.exists(), "nothing is made before it begins");
        assert!(root_of(&config, None).unwrap_err().contains("_internal"));

        let begun = SystemTime::now();
        ours.begin(begun).unwrap();
        let first = shown(&certs);
        let there = |i: u32| other.resolver().choose(Some(&format!("s{i}.internal")), &[SignatureScheme::ECDSA_NISTP256_SHA256]);
        assert!(first.contains(&there(99).expect("a certificate").cert[0].to_vec()), "the same one at both");
        assert!(there(100).is_none(), "it is not for this address");
        assert_eq!(Some(root_of(&config, None).unwrap()), ours.root().get().cloned());
        rt::block_on(async {
            ours.renew(begun + 12 * HOUR).await.unwrap();
            assert_eq!(shown(&certs), first, "there is time");
            ours.renew(begun + 17 * HOUR).await.unwrap();
            let second = shown(&certs);
            assert!(second.iter().all(|c| !first.contains(c)));
            // The intermediate is not found any more, and there is no place for another one. The sites go on
            // with what there is.
            std::fs::remove_dir_all(&dir).unwrap();
            std::fs::write(&dir, "in the way").unwrap();
            let late = begun + 70 * 24 * HOUR;
            let error = ours.renew(late).await.unwrap_err();
            assert!(error.contains("no new intermediate"), "{error}");
            assert!(shown(&certs).iter().all(|c| !second.contains(c)));
        });
        std::fs::remove_file(&dir).unwrap();
    }
}
