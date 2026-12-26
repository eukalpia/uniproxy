//! An authority of our own, for names that no public one gives a certificate for (`tls: internal`, as in
//! Caddy).
//!
//! Its root is made once and stays for ten years: clients that trust it have it installed. It signs nothing
//! but intermediates, which live for some months; one of them signs the certificates of the sites, which live
//! for a day. The directory has the root and the intermediate, each with its key in one file that only its
//! owner can read, so there is never one without the other. The certificates of the sites are nowhere but in
//! the memory: the next process makes its own.

use std::fs::{File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;
use uniproxy_rt::file::{create_dir_all_no_follow, open_append_no_follow, open_regular_read};

use crate::error::Error;
use crate::storage::write_atomic;

const ROOT: &str = "root-with-key.pem";
const INTERMEDIATE: &str = "intermediate-with-key.pem";
const LOCK: &str = "lock";

const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;
const ROOT_LIVES: i64 = 3650 * DAY;
const INTERMEDIATE_LIVES: i64 = 90 * DAY;
const LEAF_LIVES: i64 = DAY;
/// The clocks of clients may be behind ours by as much.
const EARLIER: i64 = HOUR;
/// Ours itself may be ahead by some hours at the first start, until it is set (it had the local time). Who may
/// sign stays good when that is put right.
const SIGNER_EARLIER: i64 = DAY;
/// No clock that is right shows an earlier time (2026-01-01): a machine without a battery begins in 1970. A
/// certificate that was made then would never be good.
const OLDEST_NOW: i64 = 1_767_225_600;

/// The most that is read of one of the files.
const MOST_FILE: u64 = 64 * 1024;

/// The authority, able to sign for the sites.
pub struct Authority {
    dir: PathBuf,
    /// Of this machine, for the names of the certificates.
    label: String,
    /// The certificate of the root, in PEM. (Its key is read only when it has to sign.)
    root: String,
    root_begins: i64,
    root_ends: i64,
    signer: Signer,
}

/// A certificate for a site.
pub struct Leaf {
    /// It and the intermediate, in PEM.
    pub chain: String,
    pub key: String,
    /// From when and until when it is good, in seconds since the epoch.
    pub begins: i64,
    pub ends: i64,
    /// When it is time for the next one, if that is good for longer (see [`Authority::good_until`]).
    pub renew_at: i64,
}

/// A certificate that may sign others, with its key.
struct Signer {
    cert: String,
    issuer: Issuer<'static, KeyPair>,
    begins: i64,
    ends: i64,
    /// Who it is, and who has signed it, as the certificate has them.
    subject: Vec<u8>,
    signed_by: Vec<u8>,
}

impl Authority {
    /// The authority in `dir`. What is missing there is made, once, however many processes ask at the same
    /// time; `wait`: so long for another one that makes it. `label`: the name of this machine.
    ///
    /// Files that are damaged are an error: another root would be one that no client trusts.
    pub fn open(dir: &Path, label: &str, now: SystemTime, wait: Duration) -> Result<Authority, Error> {
        let now = seconds(now);
        let label: String = label.chars().filter(|c| c.is_ascii_graphic()).take(20).collect();
        let root = match Signer::read(&dir.join(ROOT))? {
            Some(root) => root,
            None => {
                let _held = lock(dir, wait)?;
                // Another one may have made it meanwhile.
                match Signer::read(&dir.join(ROOT))? {
                    Some(root) => root,
                    None => make_root(dir, &label, now)?,
                }
            }
        };
        let signer = match Signer::read(&dir.join(INTERMEDIATE)) {
            Ok(Some(signer)) if signer.is_good(&root, now) => signer,
            // (A damaged one is made again: nobody but us knows it.)
            _ => {
                let _held = lock(dir, wait)?;
                match Signer::read(&dir.join(INTERMEDIATE)) {
                    Ok(Some(signer)) if signer.is_good(&root, now) => signer,
                    _ => make_intermediate(dir, &label, &root, now)?,
                }
            }
        };
        Ok(Authority { dir: dir.to_path_buf(), label, root: root.cert, root_begins: root.begins, root_ends: root.ends, signer })
    }

    /// The certificate of the root, in PEM: what clients have to trust.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// When the root begins and when it ends, in seconds since the epoch.
    pub fn root_lives(&self) -> (i64, i64) {
        (self.root_begins, self.root_ends)
    }

    /// Takes another intermediate when it is time for one, or when the clock was set to a time that the one it has
    /// is not good for. `Err`: it could not, and goes on with the one it has, as long as that is good.
    pub fn refresh(&mut self, now: SystemTime) -> Result<(), Error> {
        let now = seconds(now);
        if self.signer.is_best(self.root_ends, now) {
            return Ok(());
        }
        let root = Signer::read(&self.dir.join(ROOT))?.ok_or_else(|| Error::Config(format!("{} is gone", self.dir.join(ROOT).display())))?;
        // (Not for long: this thread has other things to do.)
        let _held = lock(&self.dir, Duration::ZERO)?;
        self.signer = match Signer::read(&self.dir.join(INTERMEDIATE)) {
            Ok(Some(signer)) if signer.is_good(&root, now) => signer,
            _ => make_intermediate(&self.dir, &self.label, &root, now)?,
        };
        Ok(())
    }

    /// Until when a certificate is good that is made now: not for longer than that of who signs it.
    pub fn good_until(&self, now: SystemTime) -> i64 {
        seconds(now).saturating_add(LEAF_LIVES).min(self.signer.ends)
    }

    /// A certificate for `name`, with a key of its own. `Err`: also when none can be made that is good now.
    pub fn issue(&self, name: &str, now: SystemTime) -> Result<Leaf, Error> {
        let (now, ends) = (seconds(now), self.good_until(now));
        let begins = (now - EARLIER).max(self.signer.begins);
        if !(begins..ends).contains(&now) {
            return Err(Error::Config(format!("certificate for {name}: by the clock of this machine the intermediate certificate in {} is not valid", self.dir.display())));
        }
        let failed = |e: rcgen::Error| Error::Crypto(format!("certificate for {name}: {e}"));
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(failed)?;
        let mut params = CertificateParams::new(vec![name.to_owned()]).map_err(failed)?;
        // (A longer name than this may not stand there. The names that count are the others.)
        params.distinguished_name = called((name.len() <= 64).then_some(name));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        (params.not_before, params.not_after) = (moment(begins)?, moment(ends)?);
        let cert = params.signed_by(&key, &self.signer.issuer).map_err(failed)?;
        Ok(Leaf { chain: format!("{}{}", cert.pem(), self.signer.cert), key: key.serialize_pem(), begins, ends, renew_at: renewal(begins, ends) })
    }
}

/// Whether the clock may show the right time. No certificate is made while it does not.
pub fn clock_may_be_right(now: SystemTime) -> bool {
    seconds(now) >= OLDEST_NOW
}

/// The certificate of the root that is in `dir`, in PEM. `None`: there is none yet.
pub fn root_in(dir: &Path) -> Result<Option<String>, Error> {
    Ok(Signer::read(&dir.join(ROOT))?.map(|root| root.cert))
}

impl Signer {
    /// `None`: there is no such file.
    fn read(path: &Path) -> Result<Option<Signer>, Error> {
        let failed = |e| Error::Storage(format!("reading {}", path.display()), e);
        let file = match open_regular_read(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(failed(e)),
        };
        let mut text = String::new();
        io::Read::read_to_string(&mut io::Read::take(file, MOST_FILE), &mut text).map_err(failed)?;
        // (What is wrong in it is not told: the file has a key.)
        let damaged = || Error::Config(format!("{} is damaged: put it back from a copy", path.display()));
        Signer::parse(&text).map(Some).ok_or_else(damaged)
    }

    fn parse(text: &str) -> Option<Signer> {
        const END: &str = "-----END CERTIFICATE-----";
        let cert = &text[text.find("-----BEGIN CERTIFICATE-----")?..];
        let cert = &cert[..cert.find(END)? + END.len()];
        let der = CertificateDer::from_pem_slice(cert.as_bytes()).ok()?;
        let (_, x509) = x509_parser::parse_x509_certificate(&der).ok()?;
        let key = PrivatePkcs8KeyDer::from_pem_slice(text.as_bytes()).ok()?;
        let key = KeyPair::from_pkcs8_der_and_sign_algo(&key, &PKCS_ECDSA_P256_SHA256).ok()?;
        if x509.public_key().subject_public_key.data != key.public_key_raw() {
            return None;
        }
        let name = x509.subject().iter_common_name().next()?.as_str().ok()?;
        let mut params = CertificateParams::default();
        params.distinguished_name = called(Some(name));
        params.key_usages = signs();
        Some(Signer {
            cert: format!("{cert}\n"),
            issuer: Issuer::new(params, key),
            begins: x509.validity().not_before.timestamp(),
            ends: x509.validity().not_after.timestamp(),
            subject: x509.subject().as_raw().to_vec(),
            signed_by: x509.issuer().as_raw().to_vec(),
        })
    }

    /// Whether this intermediate is good now and another one would not be better: there is time left, or it lasts
    /// as long as the root does.
    fn is_best(&self, root_ends: i64, now: i64) -> bool {
        (self.begins..self.ends).contains(&now) && (now < renewal(self.begins, self.ends) || self.ends >= root_ends)
    }

    /// The same, and it is of `root`. (Each root has a name that no other has.)
    fn is_good(&self, root: &Signer, now: i64) -> bool {
        self.signed_by == root.subject && self.is_best(root.ends, now)
    }
}

/// When less than a third of its time is left, as for the certificates of ACME.
fn renewal(begins: i64, ends: i64) -> i64 {
    ends - (ends - begins) / 3
}

fn signs() -> Vec<KeyUsagePurpose> {
    vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]
}

/// `None`: the certificate has only the names that it is for.
fn called(name: Option<&str>) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "UniProxy tls: internal");
    if let Some(name) = name {
        dn.push(DnType::CommonName, name);
    }
    dn
}

/// Says whose it is and what it is for to whoever finds it among their certificates, and no other has the
/// same name. At most 64 bytes, as X.520 wants it.
fn name_of(what: &str, label: &str, now: i64) -> Result<String, Error> {
    let mut mark = [0u8; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut mark).map_err(|_| Error::Crypto("no random numbers".into()))?;
    let day = moment(now)?.date();
    Ok(format!("UniProxy internal {what}, {label}, {day} {:02x}{:02x}", mark[0], mark[1]))
}

fn make_root(dir: &Path, label: &str, now: i64) -> Result<Signer, Error> {
    let params = authority(name_of("root", label, now)?, 1, now, now.saturating_add(ROOT_LIVES))?;
    let failed = |e| Error::Crypto(format!("root certificate: {e}"));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(failed)?;
    let cert = params.self_signed(&key).map_err(failed)?.pem();
    write(&dir.join(ROOT), &cert, &key)
}

fn make_intermediate(dir: &Path, label: &str, root: &Signer, now: i64) -> Result<Signer, Error> {
    if now >= root.ends {
        return Err(Error::Config(format!("the root in {} is no longer valid: remove the file, and a new one is made, which clients have to trust anew", dir.join(ROOT).display())));
    }
    let params = authority(name_of("issuer", label, now)?, 0, now, now.saturating_add(INTERMEDIATE_LIVES).min(root.ends))?;
    let failed = |e| Error::Crypto(format!("intermediate certificate: {e}"));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(failed)?;
    let cert = params.signed_by(&key, &root.issuer).map_err(failed)?.pem();
    write(&dir.join(INTERMEDIATE), &cert, &key)
}

/// A certificate that may sign others, `below` of them one below the other that may do so too.
fn authority(name: String, below: u8, now: i64, ends: i64) -> Result<CertificateParams, Error> {
    if now < OLDEST_NOW {
        return Err(Error::Config("the clock of this machine is years behind: no certificate is made before it is right".into()));
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = called(Some(&name));
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(below));
    params.key_usages = signs();
    params.use_authority_key_identifier_extension = true;
    (params.not_before, params.not_after) = (moment(now - SIGNER_EARLIER)?, moment(ends)?);
    Ok(params)
}

/// Writes both into one file, so that they are there together or not at all.
fn write(path: &Path, cert: &str, key: &KeyPair) -> Result<Signer, Error> {
    let text = format!(
        "The private key below signs for every site with `tls: internal`: keep this file to yourself.\n\
         Clients need the certificate alone: uniproxy --ca-cert\n\n{}\n{}\n",
        cert.trim_end(),
        key.serialize_pem().trim_end()
    );
    let made = Signer::parse(&text).ok_or_else(|| Error::Crypto("a certificate that was just made cannot be read".into()))?;
    write_atomic(path, text.as_bytes(), 0o600)?;
    Ok(made)
}

/// Makes `dir` if it is missing, and holds it against other processes until the file is dropped.
fn lock(dir: &Path, wait: Duration) -> Result<File, Error> {
    const STEP: Duration = Duration::from_millis(20);
    let path = dir.join(LOCK);
    let failed = |e| Error::Storage(format!("locking {}", path.display()), e);
    create_dir_all_no_follow(dir).map_err(|e| Error::Storage(format!("creating {}", dir.display()), e))?;
    let mut tries = 0;
    let file = loop {
        match open_append_no_follow(&path, 0o600, false) {
            // macOS says so to one of two that make the file at the same moment.
            Err(e) if e.kind() == io::ErrorKind::NotFound && tries < 10 => tries += 1,
            opened => break opened.map_err(failed)?,
        }
    };
    let mut left = wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if left.is_zero() => return Err(failed(io::ErrorKind::TimedOut.into())),
            Err(TryLockError::WouldBlock) => std::thread::sleep(STEP),
            Err(TryLockError::Error(e)) => return Err(failed(e)),
        }
        left = left.saturating_sub(STEP);
    }
}

fn seconds(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn moment(at: i64) -> Result<OffsetDateTime, Error> {
    OffsetDateTime::from_unix_timestamp(at).map_err(|_| Error::Config("the clock of this machine shows an impossible time".into()))
}

#[cfg(test)]
#[path = "internal_tests.rs"]
mod tests;
