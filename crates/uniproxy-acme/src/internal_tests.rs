use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Barrier};

use uniproxy_tls::{CertStore, RootsChoice, ServerName, client_config, server_config};
use x509_parser::prelude::{FromDer, X509Certificate};

use super::*;

/// 2026-12-26.
const NOW: i64 = 1_798_243_200;

fn at(seconds: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds as u64)
}

const WAIT: Duration = Duration::from_secs(10);

/// A directory of the test's own, removed at its end.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("uniproxy-internal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Dir(dir)
    }

    fn open(&self, now: i64) -> Result<Authority, Error> {
        Authority::open(&self.0.join("below/_internal"), "web-1", at(now), WAIT)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join("below/_internal").join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every certificate of `pem`, as DER.
fn ders(pem: &str) -> Vec<Vec<u8>> {
    CertificateDer::pem_slice_iter(pem.as_bytes()).map(|c| c.unwrap().to_vec()).collect()
}

fn text(names: &x509_parser::x509::X509Name<'_>) -> String {
    names.iter_common_name().next().map(|n| n.as_str().unwrap().to_owned()).unwrap_or_default()
}

/// Whether a client that trusts `root` and nothing else takes `leaf` for `name`.
fn is_trusted(root: &str, leaf: &Leaf, name: &str) -> bool {
    let store = CertStore::from_pem(leaf.chain.as_bytes(), leaf.key.as_bytes()).unwrap();
    let server = server_config(Arc::new(store), &[]).unwrap();
    let client = client_config(RootsChoice::CustomCaPem(root.as_bytes().to_vec()), &[]).unwrap();
    let mut client = rustls::ClientConnection::new(client, ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut server = rustls::ServerConnection::new(server).unwrap();
    let mut wire = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        wire.clear();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut &wire[..]).unwrap();
        if server.process_new_packets().is_err() {
            return false;
        }
        wire.clear();
        server.write_tls(&mut wire).unwrap();
        client.read_tls(&mut &wire[..]).unwrap();
        if client.process_new_packets().is_err() {
            return false;
        }
    }
    true
}

/// (The client looks at the clock, so these are made now.)
#[test]
fn a_client_that_trusts_the_root_trusts_the_sites() {
    let dir = Dir::new("trusted");
    let ours = Authority::open(&dir.0, "web-1", SystemTime::now(), WAIT).unwrap();
    for (host, name) in [("app.internal", "app.internal"), ("localhost", "localhost"), ("*.nas.lan", "a.nas.lan")] {
        let leaf = ours.issue(host, SystemTime::now()).unwrap();
        assert!(is_trusted(ours.root(), &leaf, name), "{host}");
        assert!(!is_trusted(ours.root(), &leaf, "other.internal"), "{host}");
        let other = Dir::new("trusted-other");
        assert!(!is_trusted(Authority::open(&other.0, "web-1", SystemTime::now(), WAIT).unwrap().root(), &leaf, name), "{host}, another root");
    }
}

#[test]
fn the_certificates_say_what_they_are_and_what_they_may() {
    let dir = Dir::new("shape");
    let ours = dir.open(NOW).unwrap();
    let leaf = ours.issue("app.internal", at(NOW)).unwrap();
    let (root, chain) = (ders(ours.root()), ders(&leaf.chain));
    assert_eq!((root.len(), chain.len()), (1, 2), "the root is not sent along");
    let parse = |der: &'static [u8]| X509Certificate::from_der(der).unwrap().1;
    let [root, site, issuer] = [root[0].clone(), chain[0].clone(), chain[1].clone()].map(|d| parse(d.leak()));

    assert!(text(root.subject()).starts_with("UniProxy internal root, web-1, 2026-12-26 "), "{}", root.subject());
    assert!(text(issuer.subject()).starts_with("UniProxy internal issuer, web-1, 2026-12-26 "), "{}", issuer.subject());
    assert!([&root, &issuer].iter().all(|c| text(c.subject()).len() <= 64));
    assert_eq!((root.issuer(), issuer.issuer(), site.issuer()), (root.subject(), root.subject(), issuer.subject()));
    let may_sign = |c: &X509Certificate<'_>| c.basic_constraints().unwrap().filter(|b| b.value.ca).map(|b| b.value.path_len_constraint);
    assert_eq!((may_sign(&root), may_sign(&issuer), may_sign(&site)), (Some(Some(1)), Some(Some(0)), None));
    let usage = site.key_usage().unwrap().unwrap().value;
    assert!(usage.digital_signature() && !usage.key_cert_sign());
    assert!(site.extended_key_usage().unwrap().unwrap().value.server_auth);

    let lives = |c: &X509Certificate<'_>| (c.validity().not_before.timestamp() - NOW, c.validity().not_after.timestamp() - NOW);
    assert_eq!((lives(&root), lives(&issuer), lives(&site)), ((-DAY, 3650 * DAY), (-DAY, 90 * DAY), (-HOUR, DAY)));
    assert_eq!((leaf.begins, leaf.ends), (NOW - HOUR, NOW + DAY));
    assert_eq!(leaf.renew_at, NOW + DAY - 25 * HOUR / 3);
}

#[test]
fn the_files_are_for_their_owner_and_stay() {
    let dir = Dir::new("files");
    let first = dir.open(NOW).unwrap();
    for name in [ROOT, INTERMEDIATE, LOCK] {
        let mode = std::fs::metadata(dir.file(name)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    let kept = [ROOT, INTERMEDIATE].map(|name| std::fs::read(dir.file(name)).unwrap());
    let second = dir.open(NOW + 30 * DAY).unwrap();
    assert_eq!((first.root(), &first.signer.cert), (second.root(), &second.signer.cert));
    assert_eq!([ROOT, INTERMEDIATE].map(|name| std::fs::read(dir.file(name)).unwrap()), kept);
    assert_eq!(root_in(&dir.0.join("below/_internal")).unwrap().as_deref(), Some(first.root()));
    assert!(!first.root().contains("PRIVATE") && root_in(&dir.0).unwrap().is_none());
}

#[test]
fn processes_that_start_together_have_one_root() {
    // (More than once: the moment in which it could go wrong is short.)
    (0..50).for_each(|_| start_together());
}

fn start_together() {
    let dir = Dir::new("together");
    let (path, start) = (dir.0.clone(), Arc::new(Barrier::new(8)));
    let all: Vec<_> = (0..8)
        .map(|_| {
            let (path, start) = (path.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                let ours = Authority::open(&path, "web-1", at(NOW), WAIT).unwrap();
                (ours.root().to_owned(), ours.signer.cert.clone())
            })
        })
        .collect();
    let mut seen: Vec<_> = all.into_iter().map(|t| t.join().unwrap()).collect();
    seen.dedup();
    assert_eq!(seen.len(), 1);
}

#[test]
fn an_intermediate_is_followed_by_another_and_the_root_stays() {
    let dir = Dir::new("renewed");
    let mut ours = dir.open(NOW).unwrap();
    let (root, first) = (ours.root().to_owned(), ours.signer.cert.clone());
    ours.refresh(at(NOW + 59 * DAY)).unwrap();
    assert_eq!(ours.signer.cert, first, "there is time");
    let late = NOW + 61 * DAY;
    ours.refresh(at(late)).unwrap();
    assert_ne!(ours.signer.cert, first);
    assert_eq!((ours.root(), dir.open(late).unwrap().signer.cert == ours.signer.cert), (root.as_str(), true));
    // A site has no certificate that is good for longer than that of its issuer.
    let end = ours.signer.ends;
    let leaf = ours.issue("a.internal", at(end - HOUR)).unwrap();
    assert_eq!((times(&leaf).1, leaf.ends, ours.good_until(at(end - HOUR))), (end, end, end));

    // Another process holds the files: this one goes on as it is, and does not wait.
    let held = lock(&dir.file(""), Duration::ZERO).unwrap();
    let before = ours.signer.cert.clone();
    assert!(ours.refresh(at(end - DAY)).is_err());
    assert_eq!(ours.signer.cert, before);
    drop(held);
    ours.refresh(at(end - DAY)).unwrap();
    assert_ne!(ours.signer.cert, before);
}

/// A root that cannot be read is no reason to make another one, which no client would trust.
#[test]
fn a_damaged_root_is_an_error_that_does_not_tell_the_key() {
    let dir = Dir::new("damaged");
    let ours = dir.open(NOW).unwrap();
    let good = std::fs::read_to_string(dir.file(ROOT)).unwrap();
    let other = Dir::new("damaged-other");
    other.open(NOW).unwrap();
    let foreign = std::fs::read_to_string(other.file(ROOT)).unwrap();
    let key_of = |text: &str| text[text.find("-----BEGIN PRIVATE").unwrap()..].to_owned();
    let secret = key_of(&good).lines().nth(1).unwrap().to_owned();
    for (what, text) in [
        ("empty", String::new()),
        ("cut", good[..good.len() - 60].to_owned()),
        ("without a key", good.replace(&key_of(&good), "")),
        ("with the key of another", good.replace(&key_of(&good), &key_of(&foreign))),
        ("a key of nonsense", good.replace(&secret, &"A".repeat(secret.len()))),
        ("the end before the beginning", format!("-----END CERTIFICATE-----\n{}", good.replace("-----END CERTIFICATE-----", ""))),
        ("binary", good.replace('\n', "\u{0}")),
    ] {
        std::fs::write(dir.file(ROOT), &text).unwrap();
        let error = dir.open(NOW).map(|_| ()).unwrap_err().to_string();
        assert!(error.contains(ROOT) && error.contains("damaged") && !error.contains(&secret[..16]), "{what}: {error}");
        assert_eq!(std::fs::read_to_string(dir.file(ROOT)).unwrap(), text, "{what}: it is left alone");
    }
    std::fs::write(dir.file(ROOT), &good).unwrap();
    // An intermediate is made again, also one that another root has signed.
    let of_other = std::fs::read(other.file(INTERMEDIATE)).unwrap();
    for text in [&b"nonsense"[..], &of_other] {
        std::fs::write(dir.file(INTERMEDIATE), text).unwrap();
        let again = dir.open(NOW).unwrap();
        assert_eq!(again.root(), ours.root());
        assert!(again.signer.signed_by == ders(ours.root()).first().map(|d| X509Certificate::from_der(d).unwrap().1.subject().as_raw().to_vec()).unwrap());
    }
}

#[test]
fn no_root_is_made_by_a_clock_that_is_wrong_and_an_old_one_is_not_used() {
    let dir = Dir::new("clock");
    let error = dir.open(1000).map(|_| ()).unwrap_err().to_string();
    assert!(error.contains("clock"), "{error}");
    assert!(!dir.file(ROOT).exists());
    dir.open(NOW).unwrap();
    let error = dir.open(NOW + 3651 * DAY).map(|_| ()).unwrap_err().to_string();
    assert!(error.contains("no longer valid"), "{error}");
}

/// When the certificate of the site begins and ends, as it says itself.
fn times(leaf: &Leaf) -> (i64, i64) {
    let der = ders(&leaf.chain).remove(0);
    let validity = X509Certificate::from_der(&der).unwrap().1.validity().clone();
    (validity.not_before.timestamp(), validity.not_after.timestamp())
}

/// Whatever the clock shows: a certificate is good when it is made, or it is not made.
#[test]
fn no_certificate_is_made_that_is_not_good_at_once() {
    let dir = Dir::new("times");
    let ours = dir.open(NOW).unwrap();
    let (begins, ends) = (ours.signer.begins, ours.signer.ends);
    for now in [begins, begins + 1, NOW, ends - DAY, ends - HOUR / 2, ends - 1] {
        let leaf = ours.issue("a.internal", at(now)).unwrap();
        assert_eq!(times(&leaf), (leaf.begins, leaf.ends));
        assert!(leaf.begins <= now && now < leaf.ends && (begins..=ends).contains(&leaf.begins) && leaf.ends <= ends, "{now}");
    }
    for now in [0, NOW - 30 * DAY, begins - 1, ends, ends + 1, ends + 2 * HOUR, ends + 400 * DAY] {
        assert!(ours.issue("a.internal", at(now)).is_err(), "{now}");
    }
}

/// The clock was set: who signs is good by the new time, with the same root.
#[test]
fn an_intermediate_is_made_again_when_the_clock_was_ahead_or_behind() {
    let dir = Dir::new("jumps");
    let mut ours = dir.open(NOW).unwrap();
    let root = ours.root().to_owned();
    // (A few hours back are no reason: the clock had the local time until it was set.)
    let first = ours.signer.cert.clone();
    ours.refresh(at(NOW - 14 * HOUR)).unwrap();
    assert_eq!(ours.signer.cert, first);
    for now in [NOW + 400 * DAY, NOW + 2 * DAY, NOW - 100 * DAY, NOW] {
        ours.refresh(at(now)).unwrap();
        assert!((ours.signer.begins, ours.signer.ends) == (now - DAY, now + 90 * DAY), "{now}");
        ours.issue("a.internal", at(now)).unwrap();
        assert_eq!(ours.root(), root);
    }
    // A clock that cannot be right changes nothing.
    let (kept, file) = (ours.signer.cert.clone(), std::fs::read(dir.file(INTERMEDIATE)).unwrap());
    assert!(!clock_may_be_right(at(1000)) && clock_may_be_right(at(NOW)));
    assert!(ours.refresh(at(1000)).unwrap_err().to_string().contains("clock"));
    assert!(dir.open(1000).is_err());
    assert_eq!((&ours.signer.cert, std::fs::read(dir.file(INTERMEDIATE)).unwrap()), (&kept, file));
}

/// The last months of a root: the intermediate lasts as long as it does, and is made once.
#[test]
fn at_the_end_of_the_root_nothing_is_made_that_outlives_it() {
    let dir = Dir::new("root-ends");
    let (_, end) = dir.open(NOW).unwrap().root_lives();
    let mut ours = dir.open(end - 40 * DAY).unwrap();
    assert_eq!(ours.signer.ends, end);
    let last = ours.signer.cert.clone();
    for now in [end - DAY, end - HOUR / 2, end - 1] {
        ours.refresh(at(now)).unwrap();
        assert_eq!((&ours.signer.cert, &dir.open(now).unwrap().signer.cert), (&last, &last), "{now}");
        assert_eq!(ours.issue("a.internal", at(now)).unwrap().ends, end);
    }
    for now in [end, end + DAY] {
        assert!(ours.refresh(at(now)).unwrap_err().to_string().contains("no longer valid"));
        assert_eq!(ours.signer.cert, last);
    }
}

#[test]
fn what_is_no_name_gets_no_certificate() {
    let dir = Dir::new("names");
    let ours = dir.open(NOW).unwrap();
    assert!(ours.issue("ünicode.internal", at(NOW)).is_err());
    // Too long for the short name, and good all the same.
    let long = format!("{}.{}.internal", "a".repeat(60), "b".repeat(60));
    let der = ders(&ours.issue(&long, at(NOW)).unwrap().chain).remove(0);
    let (_, cert) = X509Certificate::from_der(&der).unwrap();
    assert_eq!(text(cert.subject()), "");
    assert!(cert.subject_alternative_name().unwrap().unwrap().value.general_names.iter().any(|n| n.to_string().contains(&long)));
}
