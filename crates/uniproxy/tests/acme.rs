//! Automatic certificates end to end: the binary gets them from a small ACME authority of the
//! tests (`acme_ca`), serves them without a restart, and answers `acme status`, `acme renew` and
//! `acme challenge_ready`.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::acme_ca::{Ca, start as start_ca};
use crate::support::tls::seen;
use crate::support::{Proc, api, free_port};

const BIN: &str = env!("CARGO_BIN_EXE_uniproxy");
const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const SITE: &str = "auto.uniproxy-e2e.com";
const DNS_SITE: &str = "dns.uniproxy-e2e.com";

/// A directory for one test, removed when the test ends.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("acme-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Waits until `ok` holds, for at most `secs`.
fn wait_for(secs: u64, what: &str, mut ok: impl FnMut() -> bool) {
    let t = Instant::now();
    while !ok() {
        assert!(t.elapsed() < Duration::from_secs(secs), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The certificate the proxy shows for `name`, if it is one of the authority's.
fn served_by_ca(https: u16, ca: &Ca, name: &str) -> Option<Vec<u8>> {
    let der = seen(https, name)?;
    ca.state.lock().unwrap().issued.contains(&der).then_some(der)
}

struct Setup {
    /// Stopped first: the fields are dropped in this order.
    _proxy: Proc,
    _dir: Dir,
    /// The authorities, in the order given to `setup`.
    cas: Vec<Ca>,
    https: u16,
    admin: u16,
    stderr: PathBuf,
}

impl Setup {
    fn ca(&self) -> &Ca {
        &self.cas[0]
    }
}

impl Drop for Setup {
    /// A failing test shows what the proxy said.
    fn drop(&mut self) {
        if std::thread::panicking() {
            let said = std::fs::read_to_string(&self.stderr).unwrap_or_default();
            eprintln!("the proxy said:\n{said}");
        }
    }
}

/// Starts `count` authorities and the proxy. `config` gets the directory URLs of the authorities,
/// the storage directory, and the ports of the proxy (http, https, admin), and returns the
/// configuration text. Every authority's root is trusted by the proxy. The proxy's messages go to
/// `stderr.txt` in the test directory.
fn setup(tag: &str, count: usize, config: impl FnOnce(&[String], &Path, [u16; 3]) -> String) -> Setup {
    let dir = Dir::new(tag);
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let mut cas = Vec::new();
    let mut roots = String::new();
    for i in 0..count {
        let root = dir.0.join(format!("ca-root-{i}.pem"));
        let ca = start_ca(http, &root, false);
        roots.push_str(&ca.root_pem);
        cas.push(ca);
    }
    let roots_file = dir.0.join("ca-roots.pem");
    std::fs::write(&roots_file, roots).unwrap();
    let urls: Vec<String> = cas.iter().map(|c| c.url.clone()).collect();
    let storage = dir.0.join("storage");
    let config_file = dir.0.join("uniproxy.yaml");
    std::fs::write(&config_file, config(&urls, &storage, [http, https, admin])).unwrap();
    let stderr = dir.0.join("stderr.txt");
    let child = Command::new(BIN)
        .arg("-c")
        .arg(&config_file)
        .args(["--threads", "2"])
        .env("UNIPROXY_ACME_CA_ROOT", &roots_file)
        .stdout(Stdio::null())
        .stderr(File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    Setup { _proxy: Proc(child), _dir: dir, cas, https, admin, stderr }
}

/// The configuration of one authority, with the sites given as text.
fn one_ca(sites: String, tls: String) -> impl FnOnce(&[String], &Path, [u16; 3]) -> String {
    move |urls, storage, [http, https, admin]| {
        format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
             api: {{ token: {TOKEN} }}\n\
             log: {{ access: off }}\n\
             tls: {{ acme_ca: \"{}\", storage: \"{}\"{tls} }}\n\
             sites:\n{sites}",
            urls[0],
            storage.display()
        )
    }
}

fn site(name: &str) -> String {
    format!("  {name}:\n    to: [\"127.0.0.1:9\"]\n    tls: auto\n")
}

fn status_row(admin: u16, name: &str) -> Option<Vec<String>> {
    api(admin, TOKEN, "acme status")
        .lines()
        .find(|l| l.split('\t').next() == Some(name))
        .map(|l| l.split('\t').map(str::to_string).collect())
}

#[test]
fn tls_auto_site_gets_a_certificate_and_renew_replaces_it_without_restart() {
    let s = setup("renew", 1, one_ca(site(SITE), String::new()));
    let (https, admin) = (s.https, s.admin);
    let ca = s.ca();

    // The first certificate: issued by the authority, served without a restart.
    let mut first = None;
    wait_for(60, "no certificate was served", || {
        first = served_by_ca(https, ca, SITE);
        first.is_some()
    });
    let first = first.unwrap();
    let row = status_row(admin, SITE).expect("acme status lists the certificate");
    assert_eq!(row[1], "default", "{row:?}");
    assert_eq!(row[2], "Scheduled", "{row:?}");
    assert_ne!(row[3], "-", "expiry is shown: {row:?}");
    assert!(seen(https, "other.uniproxy-e2e.com").is_none(), "no certificate for a name that has none");

    // Renewal on request. The authority holds the challenge, so the first renewal is still running
    // when the second one is asked for: that one is refused, and only one order is made.
    ca.state.lock().unwrap().hold = true;
    assert!(api(admin, TOKEN, &format!("acme renew {SITE}")).contains("Task started"));
    wait_for(30, "the renewal order was not made", || ca.state.lock().unwrap().orders.len() == 2);
    assert!(api(admin, TOKEN, &format!("acme renew {SITE}")).contains("already running"));
    assert_eq!(status_row(admin, SITE).unwrap()[2], "Running");
    ca.state.lock().unwrap().hold = false;

    let mut second = None;
    wait_for(60, "the renewed certificate was not served", || {
        second = served_by_ca(https, ca, SITE).filter(|d| *d != first);
        second.is_some()
    });
    assert_eq!(ca.state.lock().unwrap().orders.len(), 2, "one renewal, one order");
    assert_ne!(second, Some(first));
    assert!(api(admin, TOKEN, "acme renew nope.example").contains("not a certificate with ACME"));
}

#[test]
fn dns01_waits_for_the_operator_and_then_the_authority_is_asked() {
    let s = setup("dns", 1, one_ca(site(DNS_SITE), ", acme_challenge: dns-01, acme_dns_cli: true".into()));
    let (https, admin) = (s.https, s.admin);
    let ca = s.ca();

    // The proxy names the record and its value in its message: the only place the operator learns them.
    let mut value = String::new();
    wait_for(30, "no TXT record was announced", || {
        let text = std::fs::read_to_string(&s.stderr).unwrap_or_default();
        let line = text.lines().find(|l| l.contains(&format!("create the TXT record _acme-challenge.{DNS_SITE} with the value ")));
        value = line.and_then(|l| l.split("with the value ").nth(1)).and_then(|v| v.split_whitespace().next()).unwrap_or_default().to_string();
        !value.is_empty()
    });
    assert!(!value.is_empty());
    assert!(ca.state.lock().unwrap().challenge_posts.is_empty(), "the challenge is answered only after the operator's signal");

    assert!(api(admin, TOKEN, &format!("acme challenge_ready {DNS_SITE} domain wrong.uniproxy-e2e.com")).contains("No TXT record"));
    assert!(api(admin, TOKEN, &format!("acme challenge_ready {SITE} domain {DNS_SITE}")).contains("not a certificate with ACME"));
    assert!(api(admin, TOKEN, &format!("acme challenge_ready {DNS_SITE} domain {DNS_SITE}")).contains("awaiting"));

    wait_for(60, "the dns-01 certificate was not served", || served_by_ca(https, ca, DNS_SITE).is_some());
    assert_eq!(ca.state.lock().unwrap().challenge_posts, vec![format!("dns {DNS_SITE}")]);
}

#[test]
fn a_wildcard_gets_its_certificate_over_dns() {
    let sites = site("\"*.wild.uniproxy-e2e.com\"");
    let s = setup("wildcard", 1, one_ca(sites, ", acme_challenge: dns-01, acme_dns_delay: 100ms".into()));
    wait_for(60, "the wildcard certificate was not served", || served_by_ca(s.https, s.ca(), "any.wild.uniproxy-e2e.com").is_some());
    assert_eq!(s.ca().state.lock().unwrap().orders[0].names, ["*.wild.uniproxy-e2e.com"]);
}

#[test]
fn named_sections_have_their_own_authority_and_a_slow_one_holds_back_only_its_own() {
    const SLOW: &str = "slow.uniproxy-e2e.com";
    const FAST: &str = "fast.uniproxy-e2e.com";
    let sites = format!(
        "  {SLOW}:\n    to: [\"127.0.0.1:9\"]\n    tls: {{ acme: slow }}\n  {FAST}:\n    to: [\"127.0.0.1:9\"]\n    tls: {{ acme: fast }}\n"
    );
    let s = setup("sections", 2, |urls, storage, [http, https, admin]| {
        format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
             api: {{ token: {TOKEN} }}\n\
             log: {{ access: off }}\n\
             acme:\n  slow: {{ ca: \"{}\" }}\n  fast: {{ ca: \"{}\" }}\n\
             tls: {{ storage: \"{}\" }}\n\
             sites:\n{sites}",
            urls[0],
            urls[1],
            storage.display()
        )
    });
    let (https, admin) = (s.https, s.admin);
    let (slow, fast) = (&s.cas[0], &s.cas[1]);
    // The slow authority holds every challenge from the start.
    slow.state.lock().unwrap().hold = true;

    wait_for(60, "the fast section's certificate was not served", || served_by_ca(https, fast, FAST).is_some());
    assert!(served_by_ca(https, slow, SLOW).is_none(), "a held authority serves nothing");
    let row = status_row(admin, SLOW).expect("the slow certificate is listed");
    assert_eq!((row[1].as_str(), row[2].as_str()), ("slow", "Running"), "{row:?}");

    slow.state.lock().unwrap().hold = false;
    let t = Instant::now();
    while served_by_ca(https, slow, SLOW).is_none() && t.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let served = served_by_ca(https, slow, SLOW).is_some();
    let st = slow.state.lock().unwrap();
    assert!(served, "slow: orders {} posts {:?} issued {}", st.orders.len(), st.challenge_posts, st.issued.len());
    drop(st);
    // Each section keeps its account and its certificates in its own directory.
    let storage = s._dir.0.join("storage");
    assert!(storage.join("slow").join(SLOW).is_dir() && storage.join("fast").join(FAST).is_dir());
}

#[test]
fn crt_store_entry_is_served_at_once_by_a_temporary_certificate_then_by_its_section() {
    const NAME: &str = "store.uniproxy-e2e.com";
    let sites = format!("  {NAME}:\n    to: [\"127.0.0.1:9\"]\n    tls: {{ acme: internal }}\n");
    let s = setup("store", 1, |urls, storage, [http, https, admin]| {
        format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
             api: {{ token: {TOKEN} }}\n\
             log: {{ access: off }}\n\
             acme:\n  internal: {{ ca: \"{}\" }}\n\
             tls: {{ storage: \"{}\", crt_store: [{{ alias: shop, acme: internal, domains: [\"{NAME}\", \"www.{NAME}\"] }}] }}\n\
             sites:\n{sites}",
            urls[0],
            storage.display()
        )
    });
    let (https, admin) = (s.https, s.admin);
    let ca = s.ca();
    // Until the authority has issued one, the entry serves a self-signed certificate of its own.
    wait_for(30, "the temporary certificate was not served", || seen(https, NAME).is_some());
    let temporary = seen(https, NAME).unwrap();
    assert!(!ca.state.lock().unwrap().issued.contains(&temporary), "the first certificate is not the authority's");
    assert!(seen(https, &format!("www.{NAME}")).is_some(), "every name of the entry is served");

    wait_for(60, "the entry's certificate was not issued", || served_by_ca(https, ca, NAME).is_some());
    let row = status_row(admin, "shop").expect("acme status lists the entry by its alias");
    assert_eq!(row[1], "internal", "{row:?}");
}

/// `acme_scheduler: off`: nothing is ordered by itself, not even what is missing; a command does it.
#[test]
fn without_the_scheduler_only_a_command_orders_a_certificate() {
    let s = setup("no-scheduler", 1, one_ca(site(SITE), ", acme_scheduler: off".to_string()));
    let (ca, orders) = (s.ca(), || s.ca().state.lock().unwrap().orders.len());
    wait_for(30, "the proxy did not start", || std::net::TcpStream::connect(("127.0.0.1", s.admin)).is_ok());
    assert_eq!(status_row(s.admin, SITE).unwrap()[2], "Stopped");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(orders(), 0);
    assert!(api(s.admin, TOKEN, &format!("acme renew {SITE}")).contains("Task started"));
    wait_for(60, "no certificate was served", || served_by_ca(s.https, ca, SITE).is_some());
    assert_eq!(orders(), 1);
}
