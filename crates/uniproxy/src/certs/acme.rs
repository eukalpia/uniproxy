//! Certificates from ACME authorities, for the sites with `tls: auto`. Every section of the
//! configuration (`tls.acme_*` is `default`, `acme.<name>` the others) has its own account and its
//! own state directory; one task schedules them all, and each round runs as a task of its own, so
//! a slow authority does not hold up the others.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_acme::{AcmeClient, AcmeConfig, CertRow, ChallengeStore, ChallengeType, Control, KeyCurve, RootsChoice, expiry_and_renewal, needs_renewal, pair_paths, temporary};
use uniproxy_config::model::{AcmeChallengeType, AcmeKeyCurve, AcmeSection};
use uniproxy_rt::{self as rt, note};
use uniproxy_tls::{ListenerCerts, ServedCerts};

use super::eab;
use super::dns_txt;
use super::files::Files;

const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// The section of the `tls.acme_*` keys, as `acme status` shows it.
pub(super) const DEFAULT_SECTION: &str = "default";
const RECHECK: Duration = Duration::from_secs(12 * 3600);
/// How often the task looks for due rounds and for requests from `acme renew`.
const TICK: Duration = Duration::from_secs(1);
/// After a failed round the pause doubles from this, up to `RETRY_MAX`, so that a name that keeps
/// failing does not use up the CA's limit of failed validations.
const RETRY_BASE: Duration = Duration::from_secs(10 * 60);
const RETRY_MAX: Duration = Duration::from_secs(6 * 3600);

/// The runtime's view of the ACME tasks: `acme status`, `acme renew`, `acme challenge_ready`.
pub(crate) struct AcmeRuntime(pub(crate) Control);

impl uniproxy_api::AcmeControl for AcmeRuntime {
    fn rows(&self) -> Vec<uniproxy_api::acme::AcmeRow> {
        use uniproxy_api::acme::{AcmeRow, AcmeState};
        self.0
            .rows()
            .into_iter()
            .map(|r| AcmeRow {
                name: r.name,
                section: r.section,
                state: if r.running {
                    AcmeState::Running
                } else if r.scheduled.is_some() {
                    AcmeState::Scheduled
                } else {
                    AcmeState::Stopped
                },
                expires: r.expires,
                scheduled: r.scheduled,
            })
            .collect()
    }

    fn renew(&self, cert: &str) -> Result<String, String> {
        self.0.request_renew(cert)
    }

    fn challenge_ready(&self, cert: &str, domain: &str) -> Result<String, String> {
        let left = self.0.challenge_ready(cert, domain)?;
        Ok(format!("{left} authorization(s) still awaiting acknowledgement."))
    }
}

/// One section with the certificates it issues.
pub(crate) struct Plan {
    /// `default` for the `tls.acme_*` keys, otherwise the name in the `acme` block.
    pub(crate) name: String,
    pub(crate) orders: Vec<Order>,
    /// Where the section keeps its account and certificates.
    pub(crate) storage: PathBuf,
    pub(crate) settings: AcmeSection,
}

/// One certificate: a site's, or a `crt_store` entry's.
pub(crate) struct Order {
    /// The certificate's name: its directory in the state, and its name in `acme status`.
    pub(crate) cert: String,
    /// The names it is for; the first is the CN.
    pub(crate) domains: Vec<String>,
    /// Served from the start as a self-signed certificate with this key, until the CA issues one
    /// (HAProxy's temporary pair for `acme`). `None`: nothing is served until it is issued.
    pub(crate) temporary: Option<KeyCurve>,
    /// The listeners that serve it.
    pub(crate) on: Vec<ListenerCerts>,
}

/// A site whose certificate an authority is to issue.
pub(super) struct Auto {
    pub(super) section: String,
    pub(super) host: String,
    /// Where the site is: 0 for `listen.https`, then each of `listen.more`.
    pub(super) on: usize,
}

pub(crate) struct Acme {
    pub(crate) challenges: ChallengeStore,
    /// What `acme status` shows and `acme renew` and `acme challenge_ready` act on.
    control: Control,
    plans: Vec<Plan>,
    certs: Arc<ServedCerts>,
    /// `acme_scheduler: auto`: due rounds run by themselves. Off: only `acme renew` starts one.
    scheduler: bool,
    /// The servers of `dns`: where `challenge-ready dns` looks the TXT records up.
    dns: Vec<std::net::SocketAddr>,
}

/// The plans of the sections that the sites and the `crt_store` entries use, in the order of the
/// configuration: `default` (the `tls.acme_*` keys) first. A host that a `crt_store` entry names is
/// issued by that entry, not on its own; one that is at several addresses is issued once. `listeners`:
/// their certificates, by [`Auto::on`]; an entry is served on `listen.https` as well.
pub(super) fn plans(config: &uniproxy_config::Config, auto: &[Auto], listeners: &[Option<&ListenerCerts>], files: Files<'_>) -> Vec<Plan> {
    let base = files.path(&config.tls.storage.clone().unwrap_or_else(default_storage));
    let resolved = |mut settings: AcmeSection| {
        settings.account_key = settings.account_key.map(|p| files.path(&p));
        if let Some(eab) = &mut settings.eab {
            eab.key_id_file = files.path(&eab.key_id_file);
            eab.mac_key_file = files.path(&eab.mac_key_file);
        }
        settings
    };
    let sections = std::iter::once((DEFAULT_SECTION.to_string(), resolved(config.tls.default_acme()), base.clone())).chain(
        config.acme.iter().map(|a| (a.name.clone(), resolved(a.section.clone()), base.join(&a.name))),
    );
    let store = &config.tls.crt_store;
    let covered = |host: &str| store.iter().any(|e| e.domains.iter().any(|d| d == host));
    let certs = |on: BTreeSet<usize>| -> Vec<ListenerCerts> { on.into_iter().filter_map(|i| listeners.get(i).copied().flatten().cloned()).collect() };
    let of_entry = |domains: &[String]| certs(auto.iter().filter(|a| domains.contains(&a.host)).map(|a| a.on).chain([0]).collect());
    sections
        .filter_map(|(name, settings, storage)| {
            let mut orders: Vec<Order> = store
                .iter()
                .filter(|e| e.section == name)
                .map(|e| Order {
                    cert: e.alias.clone().unwrap_or_else(|| e.domains.first().cloned().unwrap_or_default()),
                    domains: e.domains.clone(),
                    temporary: Some(curve(e.key_curve)),
                    on: of_entry(&e.domains),
                })
                // Nobody would be shown it.
                .filter(|order| !order.on.is_empty())
                .collect();
            // In the order of the sites.
            let mut hosts: Vec<(&str, BTreeSet<usize>)> = Vec::new();
            let mut seen: HashMap<&str, usize> = HashMap::new();
            for a in auto.iter().filter(|a| a.section == name && !covered(&a.host)) {
                let at = *seen.entry(&a.host).or_insert(hosts.len());
                if at == hosts.len() {
                    hosts.push((&a.host, BTreeSet::new()));
                }
                hosts[at].1.insert(a.on);
            }
            orders.extend(hosts.into_iter().map(|(host, on)| Order { cert: host.to_owned(), domains: vec![host.to_owned()], temporary: None, on: certs(on) }));
            (!orders.is_empty()).then_some(Plan { name, orders, storage, settings })
        })
        .collect()
}

/// The curve the configuration names, as the ACME client takes it.
fn curve(c: AcmeKeyCurve) -> KeyCurve {
    match c {
        AcmeKeyCurve::P256 => KeyCurve::P256,
        AcmeKeyCurve::P384 => KeyCurve::P384,
    }
}

pub(super) fn default_storage() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(h) => Path::new(&h).join(".local/share/uniproxy"),
        None => PathBuf::from("/var/lib/uniproxy"),
    }
}

/// Can a public CA issue a certificate for `host`? Like Caddy: not for IP literals,
/// single-label names, `localhost`, or reserved/special-use zones (RFC 2606, 6761, 8375).
pub(super) fn publicly_certifiable(host: &str) -> bool {
    const RESERVED: &[&str] = &[
        "test",
        "example",
        "invalid",
        "localhost",
        "local",
        "internal",
        "lan",
        "home.arpa",
        "onion",
    ];
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() || h.starts_with('[') || !h.contains('.') {
        return false;
    }
    !RESERVED
        .iter()
        .any(|z| h == *z || h.ends_with(&format!(".{z}")))
}

fn challenge(config: &uniproxy_config::Config, section: &str) -> Option<AcmeChallengeType> {
    if section == DEFAULT_SECTION {
        return Some(config.tls.default_acme().challenge);
    }
    config.acme.iter().find(|a| a.name == section).map(|a| a.section.challenge)
}

/// Whether the section gets certificates for `*.example.com`: only the records of the domain prove that
/// all of its names are ours (RFC 8555 7.4.1).
pub(super) fn proves_wildcards(config: &uniproxy_config::Config, section: &str) -> bool {
    challenge(config, section) == Some(AcmeChallengeType::Dns01)
}

/// Whether the authority of the section asks over `listen.http`: the others look at the records of the domain,
/// or ask over `listen.https`.
pub(super) fn asks_over_http(config: &uniproxy_config::Config, section: &str) -> bool {
    challenge(config, section) == Some(AcmeChallengeType::Http01)
}

/// The certificate chain and the key of `name` as they are now (see `uniproxy_acme::pair_paths`).
fn cert_files(storage: &Path, name: &str) -> (PathBuf, PathBuf) {
    pair_paths(&storage.join(name))
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Largest PEM file read from the ACME state directory or test CA root.
const MAX_PEM_FILE: u64 = 64 << 20;

fn read_pem(path: &Path) -> std::io::Result<Vec<u8>> {
    uniproxy_io::file::read_whole(path, MAX_PEM_FILE)
}

/// Takes the ACME certificates already on disk, and the temporary ones for the orders that have
/// none. A damaged pair is issued again by the next round.
fn serve_auto(orders: &[Order], storage: &Path) {
    for order in orders {
        let (cp, kp) = cert_files(storage, &order.cert);
        // The key is the certificate's name, not its path: a renewal writes another generation, and
        // that one must replace this certificate, not sit beside it.
        let key = format!("acme:{}", order.cert);
        let add = |cert: &[u8], private: &[u8]| order.on.iter().try_for_each(|certs| certs.add(&key, cert, private, &order.domains).map(drop));
        if let (Ok(c), Ok(k)) = (read_pem(&cp), read_pem(&kp)) {
            if let Err(e) = add(&c, &k) {
                note!("warning: {}: {e}; it will be issued again", cp.display());
            }
        } else if let Some(curve) = order.temporary
            && let Ok((c, k)) = temporary(&order.domains, curve)
            && let Err(e) = add(c.as_bytes(), k.as_bytes())
        {
            note!("warning: {}: temporary certificate: {e}", cp.display());
        }
    }
}

/// The pause after the `n`-th failed round in a row (`n` from 0): 10 minutes, doubled, at most 6 hours.
fn retry_pause(n: u32) -> Duration {
    RETRY_BASE.checked_mul(1u32 << n.min(16)).unwrap_or(RETRY_MAX).min(RETRY_MAX)
}

/// The pause plus up to a tenth of it, so that many servers do not come back at the same moment.
fn jittered(pause: Duration) -> Duration {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::from(d.subsec_nanos()));
    let spread = pause.as_nanos() as u64 / 10;
    pause + Duration::from_nanos(if spread == 0 { 0 } else { nanos % spread })
}

/// What has become of a round.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Round {
    Done,
    /// The authority was asked in vain, or for a part of it.
    Failed,
    /// Nobody was asked: what it gives could not be kept.
    NoRoom,
}

impl Plan {
    /// Whether the certificates of `orders` can be written where the section keeps them. A storage that is
    /// missing is made.
    fn has_room<'a>(&self, orders: impl IntoIterator<Item = &'a Order>) -> Result<(), String> {
        use uniproxy_io::file;
        let of_names = orders.into_iter().map(|o| self.storage.join(&o.cert)).filter(|dir| std::fs::symlink_metadata(dir).is_ok());
        let try_dir = |dir: PathBuf| {
            let done = file::create_dir_all_no_follow(&dir).and_then(|()| file::check_dir_writable(&dir.join("cert.pem")));
            done.map_err(|e| format!("tls.storage: {} cannot be written: {e}", dir.display()))
        };
        std::iter::once(self.storage.clone()).chain(of_names).try_for_each(try_dir)
    }
}

/// The state of a section while the task runs.
struct Section {
    plan: Plan,
    /// A round is running for it.
    busy: Cell<bool>,
    /// When the next round is due, seconds since the epoch.
    due: Cell<i64>,
    /// Failed rounds in a row; the pause after a failure doubles with each.
    failures: Cell<u32>,
}

impl Section {
    fn new(plan: Plan) -> Section {
        Section { plan, busy: Cell::new(false), due: Cell::new(now_secs()), failures: Cell::new(0) }
    }

    /// A round of a section that is busy. If `moves`, the next one is due when it has ended, however that comes about.
    fn begins(&self, moves: bool) -> Running<'_> {
        Running { section: self, moves, ended: Round::Failed }
    }
}

/// A round of a section, until this is dropped. One that breaks off by a bug has failed: the section is not
/// left alone for good.
struct Running<'a> {
    section: &'a Section,
    moves: bool,
    ended: Round,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let s = self.section;
        if self.moves {
            let pause = match self.ended {
                Round::Done => {
                    s.failures.set(0);
                    RECHECK
                }
                Round::Failed => {
                    let n = s.failures.get();
                    s.failures.set(n.saturating_add(1));
                    retry_pause(n)
                }
                // The authority knows nothing of it.
                Round::NoRoom => RETRY_BASE,
            };
            s.due.set(now_secs() + jittered(pause).as_secs() as i64);
        }
        s.busy.set(false);
    }
}

/// `acme status` shows that a certificate is being issued, until this is dropped.
struct Issuing<'a>(&'a Control, &'a str);

impl<'a> Issuing<'a> {
    fn of(control: &'a Control, name: &'a str) -> Issuing<'a> {
        control.update(name, |r| r.running = true);
        Issuing(control, name)
    }
}

impl Drop for Issuing<'_> {
    fn drop(&mut self) {
        self.0.update(self.1, |r| r.running = false);
    }
}

/// Everything the rounds share, on this thread.
struct Runner {
    sections: Vec<Section>,
    challenges: ChallengeStore,
    control: Control,
    certs: Arc<ServedCerts>,
    /// `acme renew` requests for a section whose round is running: they wait for it.
    waiting: RefCell<Vec<String>>,
    scheduler: bool,
    dns: Vec<std::net::SocketAddr>,
}

impl Acme {
    /// For the sections `plans`. Those with a certificate from before are served at once (after
    /// the caller publishes them).
    pub(super) fn new(plans: Vec<Plan>, certs: Arc<ServedCerts>, scheduler: bool, dns: Vec<std::net::SocketAddr>) -> Acme {
        let mut rows = Vec::new();
        for plan in &plans {
            serve_auto(&plan.orders, &plan.storage);
            for order in &plan.orders {
                let (cp, _) = cert_files(&plan.storage, &order.cert);
                let (expires, mut scheduled) = read_pem(&cp).ok().and_then(|pem| expiry_and_renewal(&pem)).unzip();
                if !scheduler {
                    scheduled = None;
                }
                let dns01 = plan.settings.challenge == AcmeChallengeType::Dns01;
                rows.push(CertRow { name: order.cert.clone(), section: plan.name.clone(), running: false, expires, scheduled, dns01 });
            }
        }
        Acme { challenges: ChallengeStore::new(), control: Control::new(rows), plans, certs, scheduler, dns }
    }

    /// The directories of the sections, for the user that will write there: `/var/lib` is closed to it. Called
    /// by root before it gives up its rights. What goes wrong is seen by [`Acme::check_storage`].
    pub(crate) fn make_storage(&self, uid: Option<u32>, gid: Option<u32>) {
        for plan in &self.plans {
            let _ = uniproxy_io::file::make_dir_for(&plan.storage, uid, gid);
        }
    }

    /// Tells the operator, with the rights that this process has kept, when no certificate could be written. It
    /// is no reason not to serve: those that are there are good for weeks.
    pub(crate) fn check_storage(&self, user: Option<&str>) {
        /// Certificates that are looked at: whoever is wrong about one is wrong about all, and there may be thousands.
        const SOME: usize = 20;
        for plan in &self.plans {
            if let Err(e) = plan.has_room(plan.orders.iter().take(SOME)) {
                let user = user.map_or_else(|| uniproxy_io::effective_uid().to_string(), str::to_owned);
                note!(
                    "warning: {e}. No certificate of the section {} can be issued or renewed until the user {user} may write there: \
                     chown -R {user} {}, or give another directory in tls.storage",
                    plan.name,
                    plan.storage.display()
                );
            }
        }
    }

    /// The control of the runtime commands. Taken before [`run`](Self::run) consumes the task.
    pub(crate) fn control(&self) -> Control {
        self.control.clone()
    }

    /// Schedules the rounds of every section. A round runs as a task of its own, one per section,
    /// so a slow CA does not wait for the others. Runs on one event-loop thread.
    pub(crate) async fn run(self) {
        let sections = self.plans.into_iter().map(Section::new).collect();
        let runner = Rc::new(Runner {
            sections,
            challenges: self.challenges,
            control: self.control,
            certs: self.certs,
            waiting: RefCell::new(Vec::new()),
            scheduler: self.scheduler,
            dns: self.dns,
        });
        loop {
            let asked = runner.control.take_renew_requests();
            runner.waiting.borrow_mut().extend(asked);
            let now = now_secs();
            for (i, s) in runner.sections.iter().enumerate() {
                if s.busy.get() {
                    continue;
                }
                let asked: Vec<String> = {
                    let mut waiting = runner.waiting.borrow_mut();
                    let (mine, rest): (Vec<String>, Vec<String>) = waiting.drain(..).partition(|n| s.plan.orders.iter().any(|o| o.cert == *n));
                    *waiting = rest;
                    mine
                };
                if asked.is_empty() && (!runner.scheduler || now < s.due.get()) {
                    continue;
                }
                s.busy.set(true);
                let runner = runner.clone();
                let only = (!asked.is_empty()).then_some(asked);
                rt::spawn(async move { runner.round(i, only).await });
            }
            rt::sleep(TICK).await;
        }
    }
}

impl Runner {
    /// One round of section `i`: the certificates in `only` (from `acme renew`), or every one that
    /// needs renewal. Only an ordinary round moves the schedule: a renewal asked for by hand must
    /// not push back the certificates that were due.
    async fn round(&self, i: usize, only: Option<Vec<String>>) {
        let section = &self.sections[i];
        let mut running = section.begins(only.is_none());
        running.ended = self.issue_orders(&section.plan, only.as_deref()).await;
    }

    /// Refreshes the rows of `acme status` of `plan` from the files on disk.
    fn refresh_rows(&self, plan: &Plan) {
        for order in &plan.orders {
            let (cp, _) = cert_files(&plan.storage, &order.cert);
            let (expires, scheduled) = read_pem(&cp).ok().and_then(|pem| expiry_and_renewal(&pem)).unzip();
            let scheduled = scheduled.filter(|_| self.scheduler);
            self.control.update(&order.cert, |r| {
                r.expires = expires;
                r.scheduled = scheduled;
            });
        }
    }

    async fn issue_orders(&self, plan: &Plan, only: Option<&[String]>) -> Round {
        let mut client: Option<AcmeClient> = None;
        let mut all_ok = true;
        let mut no_room = false;
        let mut changed = false;
        for order in &plan.orders {
            let (cp, _) = cert_files(&plan.storage, &order.cert);
            let wanted = match only {
                Some(names) => names.contains(&order.cert),
                None => !read_pem(&cp).is_ok_and(|pem| !needs_renewal(&pem, SystemTime::now())),
            };
            if !wanted {
                continue;
            }
            let name = order.cert.as_str();
            // An authority gives only so many certificates for the same names: none is asked for that would be lost.
            if let Err(e) = plan.has_room([order]) {
                note!("acme: {name}: {e}; its certificate is not ordered before that is put right");
                no_room = true;
                continue;
            }
            let issuing = Issuing::of(&self.control, name);
            if client.is_none() {
                match self.client(plan).await {
                    Ok(c) => client = Some(c),
                    Err(e) => {
                        note!("acme: section {}: account at {}: {e}", plan.name, plan.settings.ca.as_deref().unwrap_or(LETS_ENCRYPT));
                        return Round::Failed;
                    }
                }
            }
            let c = client.as_mut().expect("client");
            let domains: Vec<&str> = order.domains.iter().map(String::as_str).collect();
            match c.issue_named(name, &domains).await {
                Ok(_) => {
                    note!("acme: certificate for {name} issued");
                    note!("acme newcert {}", cp.display());
                    changed = true;
                }
                Err(e) => {
                    note!("acme: {name}: {e}");
                    all_ok = false;
                }
            }
            drop(issuing);
            self.refresh_rows(plan);
        }
        if changed {
            serve_auto(&plan.orders, &plan.storage);
            self.certs.publish();
        }
        match (all_ok, no_room) {
            (false, _) => Round::Failed,
            (true, true) => Round::NoRoom,
            (true, false) => Round::Done,
        }
    }

    /// The client of a section: its account is created or read here.
    async fn client(&self, plan: &Plan) -> Result<AcmeClient, uniproxy_acme::Error> {
        let s = &plan.settings;
        let mut cfg = AcmeConfig::new(s.ca.clone().unwrap_or_else(|| LETS_ENCRYPT.to_string()), plan.storage.clone(), self.challenges.clone());
        cfg.contact = s.email.iter().map(|e| format!("mailto:{e}")).collect();
        cfg.profile = s.profile.clone();
        cfg.key_curve = curve(s.key_curve);
        cfg.account_key = s.account_key.clone();
        cfg.challenge = match s.challenge {
            AcmeChallengeType::Http01 => ChallengeType::Http01,
            AcmeChallengeType::Dns01 => ChallengeType::Dns01,
            AcmeChallengeType::TlsAlpn01 => ChallengeType::TlsAlpn01,
        };
        cfg.dns = self.control.dns();
        cfg.dns_delay = s.dns_delay;
        cfg.dns_cli = s.dns_cli;
        cfg.dns_timeout = s.dns_timeout.unwrap_or(Duration::from_secs(600));
        cfg.eab_files = s.eab.as_ref().map(eab::files);
        cfg.provider_name = s.provider_name.clone();
        cfg.dns_check = s.dns_check;
        cfg.txt = Some(dns_txt::source(self.dns.clone()));
        cfg.vars = s.vars.clone();
        // Test CAs (Pebble, a private ACME server) bring their own root.
        cfg.roots = match std::env::var_os("UNIPROXY_ACME_CA_ROOT") {
            Some(p) => RootsChoice::CustomCaPem(read_pem(Path::new(&p)).map_err(|e| uniproxy_acme::Error::Config(format!("UNIPROXY_ACME_CA_ROOT {}: {e}", Path::new(&p).display())))?),
            None => RootsChoice::WebPki,
        };
        cfg.agree_to_terms = true;
        AcmeClient::new(cfg).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::publicly_certifiable as ok;

    #[test]
    fn account_key_eab_files_and_storage_start_from_the_configuration_directory() {
        let src = "tls: {acme_account_key: acct.key, acme_eab: {key_id_file: kid, mac_key_file: mac}, storage: st}\nsites:\n  a.example.com:\n    to: a:1\n";
        let cfg = uniproxy_config::from_yaml(src, "config.yaml").unwrap();
        let dir = Path::new("/etc/uniproxy");
        let auto = [Auto { section: "default".into(), host: "a.example.com".into(), on: 0 }];
        let plans = plans(&cfg, &auto, &[], Files::of(Some(dir)));
        let s = &plans[0].settings;
        assert_eq!(s.account_key, Some(PathBuf::from("/etc/uniproxy/acct.key")));
        let eab = s.eab.as_ref().unwrap();
        assert_eq!((eab.key_id_file.clone(), eab.mac_key_file.clone()), (PathBuf::from("/etc/uniproxy/kid"), PathBuf::from("/etc/uniproxy/mac")));
        assert_eq!(plans[0].storage, PathBuf::from("/etc/uniproxy/st"));
    }

    /// A site at two addresses is one name for the authority, which gives only so many certificates for it.
    #[test]
    fn a_host_at_several_addresses_is_ordered_once_and_served_at_each() {
        let src = "tls: {crt_store: [{acme: default, domains: [b.example.com, c.example.com]}]}\nsites:\n  a.example.com:\n    to: a:1\n";
        let cfg = uniproxy_config::from_yaml(src, "config.yaml").unwrap();
        let all = Arc::<ServedCerts>::default();
        let listeners = [all.listener(), all.listener(), all.listener()];
        let auto: Vec<Auto> = [("a", 0), ("a", 2), ("b", 1), ("d", 2)].map(|(h, on)| Auto { section: "default".into(), host: format!("{h}.example.com"), on }).into();
        let orders = |listeners: &[Option<&ListenerCerts>]| -> Vec<(String, usize)> {
            plans(&cfg, &auto, listeners, Files::of(None)).iter().flat_map(|p| &p.orders).map(|o| (o.cert.clone(), o.on.len())).collect()
        };
        let of = |all: &[(&str, usize)]| all.iter().map(|(h, n)| (format!("{h}.example.com"), *n)).collect::<Vec<_>>();
        assert_eq!(orders(&listeners.each_ref().map(Some)), of(&[("b", 2), ("a", 2), ("d", 1)]));
        // Nothing is served on listen.https: its share is left out.
        assert_eq!(orders(&[None, Some(&listeners[1]), Some(&listeners[2])]), of(&[("b", 1), ("a", 1), ("d", 1)]));
    }

    #[test]
    fn a_failing_name_waits_longer_each_time_up_to_six_hours() {
        let minutes: Vec<u64> = (0..9).map(|n| retry_pause(n).as_secs() / 60).collect();
        assert_eq!(minutes, [10, 20, 40, 80, 160, 320, 360, 360, 360]);
        let j = jittered(Duration::from_secs(600));
        assert!(j >= Duration::from_secs(600) && j < Duration::from_secs(660));
    }

    /// Nobody would renew the certificates of a section that is thought to be busy.
    #[test]
    fn a_round_that_breaks_off_is_a_failed_one() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let row = CertRow { name: "a".into(), section: "x".into(), running: false, expires: None, scheduled: None, dns01: false };
        let control = Control::new(vec![row]);
        let is_running = || control.rows()[0].running;
        let section = Section::new(Plan { name: "x".into(), orders: Vec::new(), storage: PathBuf::new(), settings: Default::default() });
        let round = |moves: bool, end: &dyn Fn() -> Round| {
            section.busy.set(true);
            let broken = catch_unwind(AssertUnwindSafe(|| {
                let mut running = section.begins(moves);
                let _issuing = Issuing::of(&control, "a");
                assert!(is_running());
                running.ended = end();
            }));
            assert!(!section.busy.get() && !is_running());
            (broken.is_err(), section.failures.get(), section.due.get() - now_secs())
        };
        let simulated = || -> Round { panic!("simulated bug") };
        for n in 1..=2 {
            let (broken, failures, due) = round(true, &simulated);
            assert_eq!((broken, failures), (true, n));
            assert!(due >= retry_pause(n - 1).as_secs() as i64 - 1, "{due}");
        }
        // One that somebody has asked for changes nothing of the plan.
        let before = section.due.get();
        assert_eq!((round(false, &simulated).1, section.due.get()), (2, before));
        assert_eq!(round(true, &|| Round::Done).1, 0);
    }

    #[test]
    fn only_public_names_get_acme_certificates() {
        for good in [
            "example.com",
            "www.example.co.uk",
            "a.b.c.dev",
            "EXAMPLE.ORG.",
        ] {
            assert!(ok(good), "{good}");
        }
        for bad in [
            "localhost",
            "a.test",
            "x.localhost",
            "printer.local",
            "app.internal",
            "nas.lan",
            "box.home.arpa",
            "10.0.0.1",
            "::1",
            "[::1]",
            "intranet",
            "foo.example",
            "x.invalid",
            "abc.onion",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }
}
