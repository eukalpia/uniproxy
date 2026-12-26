//! The certificates of the listeners, changed while they run. Every change builds a new
//! [`CertStore`] for each listener from the book and publishes it through [`ReloadableCerts`]: a
//! handshake that starts after the change uses the new store, and one that is in progress keeps
//! the store it started with. The book is behind a `Mutex` that only the admin endpoint and the
//! ACME task take; handshakes never touch it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::book::{CertBook, Listing, Status};
use crate::cert::{CertStore, ReloadableCerts};
use crate::error::Error;
use crate::info::Details;
use crate::trust::Trust;

/// One stapled response, as `show ssl ocsp-response` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StapleRow {
    /// The file of the certificate.
    pub path: String,
    /// The CertID as DER, the key that `show ssl ocsp-response <id>` takes.
    pub cert_id_der: Vec<u8>,
    /// The issuer name hash, the issuer key hash and the serial number of the CertID.
    pub name_hash: Vec<u8>,
    pub key_hash: Vec<u8>,
    pub serial: Vec<u8>,
    /// The response as DER, and as base64 of that.
    pub response: Vec<u8>,
    pub response_base64: String,
    /// thisUpdate and nextUpdate, seconds since the epoch.
    pub this_update: i64,
    pub next_update: i64,
}

fn base64_of(der: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(der)
}

/// What the automatic update of a certificate's response last did. `show ssl ocsp-updates` prints it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UpdateStatus {
    #[default]
    Unknown,
    Successful,
    HttpError,
    CheckFailure,
    Insertion,
}

impl UpdateStatus {
    /// The number HAProxy prints for the status.
    pub fn code(self) -> u8 {
        match self {
            UpdateStatus::Unknown => 0,
            UpdateStatus::Successful => 1,
            UpdateStatus::HttpError => 2,
            UpdateStatus::CheckFailure => 4,
            UpdateStatus::Insertion => 5,
        }
    }

    /// The text HAProxy prints for the status.
    pub fn text(self) -> &'static str {
        match self {
            UpdateStatus::Unknown => "Unknown",
            UpdateStatus::Successful => "Update successful",
            UpdateStatus::HttpError => "HTTP error",
            UpdateStatus::CheckFailure => "OCSP response check failure",
            UpdateStatus::Insertion => "Error during insertion",
        }
    }
}

/// The counts and the last result of the automatic update of one certificate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpdateState {
    pub status: UpdateStatus,
    pub successes: u32,
    pub failures: u32,
    /// When the last successful update was, seconds since the epoch.
    pub last_update: Option<i64>,
}

/// A certificate whose responder the automatic update may ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspCandidate {
    pub name: String,
    /// The leaf and its issuer, as DER.
    pub leaf: Vec<u8>,
    pub issuer: Vec<u8>,
    /// The first OCSP URI of the leaf.
    pub url: String,
    /// When the stapled response stops being good (after its margin), if there is one.
    pub expires: Option<i64>,
    /// The file asked for updates itself (`ocsp_update`).
    pub wanted: bool,
}

/// What the configuration says of the OCSP of one certificate file.
#[derive(Debug, Clone, Copy, Default)]
pub struct Staple<'a> {
    /// A DER response to staple.
    pub response: Option<&'a [u8]>,
    /// The PEM of the issuer, when the chain does not have it.
    pub issuer: Option<&'a [u8]>,
    /// Its responses are updated, whatever the process-wide switch says.
    pub update: bool,
}

impl Staple<'_> {
    /// The certificate in PEM `cert` with its key, for `sites`, and all this.
    pub(crate) fn on(&self, cert: &[u8], key: &[u8], sites: &[String], now: i64) -> Result<crate::cert::Certified, Error> {
        let mut certified = crate::cert::certified_for(cert, key, sites)?;
        certified.ocsp_update = self.update;
        if let Some(issuer) = self.issuer {
            let issuer = CertificateDer::from_pem_slice(issuer).map_err(|e| Error::Pem(format!("issuer: {e}")))?;
            certified.issuer = Some(issuer);
        }
        match self.response {
            Some(response) => certified.staple(response, now).map_err(|r| Error::Ocsp(r.to_string())),
            None => Ok(certified),
        }
    }
}

/// The certificate files of the process. The admin endpoint shows and changes them.
#[derive(Default)]
pub struct ServedCerts {
    state: Mutex<State>,
    /// The automatic update of each certificate, by file name.
    updates: Mutex<BTreeMap<String, UpdateState>>,
    /// The files that `update ssl ocsp-response` asked to update now.
    asked: Mutex<std::collections::BTreeSet<String>>,
    /// Taken before `state` by every change of the crt-list lines and by a commit, so that they do
    /// not interleave. A change may take `state` again while it holds this (see `crt_add`).
    pub(crate) changes: Mutex<()>,
    /// The crt-list lines of each listener that has some, in the order they were registered.
    crt: std::sync::RwLock<Vec<std::sync::Arc<dyn crate::crt_control::CrtControl>>>,
    /// The files that a crt-list says are for tokens too (`jwt on`).
    for_tokens: Mutex<std::collections::BTreeSet<String>>,
}

impl ServedCerts {
    /// Registers the crt-list lines of one listener.
    pub fn add_crt_control(&self, control: std::sync::Arc<dyn crate::crt_control::CrtControl>) {
        self.crt.write().unwrap_or_else(|p| p.into_inner()).push(control);
    }

    /// The crt-list lines of every listener that has some.
    pub fn crt_controls(&self) -> Vec<std::sync::Arc<dyn crate::crt_control::CrtControl>> {
        self.crt.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) book: CertBook,
    pub(crate) crt: crate::crt_registry::CrtState,
    /// What the handshakes read, for each shelf of the book.
    resolvers: Vec<Arc<ReloadableCerts>>,
    pub(crate) trust: Trust,
}

impl State {
    /// The handshakes that start from now on use the files as they are.
    fn publish(&self) {
        for (shelf, resolver) in self.resolvers.iter().enumerate() {
            resolver.replace(self.book.store(shelf));
        }
    }
}

/// The certificates that one listener serves, out of those of the process.
#[derive(Clone)]
pub struct ListenerCerts {
    all: Arc<ServedCerts>,
    shelf: usize,
    resolver: Arc<ReloadableCerts>,
}

impl ListenerCerts {
    /// For the configured files and for ACME: takes the certificate in PEM `cert` (chain) with its
    /// key `key` under the name `name`. Replaces a file of the same name. `sites`: those that the
    /// configuration gives it to; returned are the ones it does not cover, for which it will not
    /// be served. It is served after [`publish`](Self::publish).
    pub fn add(&self, name: &str, cert: &[u8], key: &[u8], sites: &[String]) -> Result<Vec<String>, Error> {
        self.add_stapled(name, cert, key, sites, None, 0)
    }

    /// As [`add`](Self::add), with an OCSP response to staple: `response` is DER, checked against the
    /// issuer in the chain at `now` (seconds since the epoch). A response that is not good for the
    /// certificate is an error, and the certificate is not added.
    pub fn add_stapled(&self, name: &str, cert: &[u8], key: &[u8], sites: &[String], response: Option<&[u8]>, now: i64) -> Result<Vec<String>, Error> {
        self.add_with(name, cert, key, sites, Staple { response, issuer: None, update: false }, now)
    }

    /// As [`add_stapled`](Self::add_stapled), with what the configuration says of this file's OCSP.
    pub fn add_with(&self, name: &str, cert: &[u8], key: &[u8], sites: &[String], staple: Staple<'_>, now: i64) -> Result<Vec<String>, Error> {
        let certified = staple.on(cert, key, sites, now)?;
        let others = sites.iter().filter(|s| !certified.covers(s)).cloned().collect();
        self.all.state().book.put(self.shelf, name, certified, sites);
        Ok(others)
    }

    /// Clients that ask for a name which no certificate has, or for none, get that of the file
    /// `name`. Without it they are refused.
    pub fn set_default(&self, name: &str) {
        self.all.state().book.set_default(self.shelf, name);
    }

    /// The handshakes that start from now on use the files as they are.
    pub fn publish(&self) {
        self.all.state().publish();
    }

    /// Whether the published certificates cover `name` the way a handshake for it would pick one
    /// (an exact name, or a wildcard one label up).
    pub fn covers(&self, name: &str) -> bool {
        self.resolver.get().covers(name)
    }

    /// Whether any certificate is published.
    pub fn serves_any(&self) -> bool {
        !self.resolver.get().is_empty()
    }

    /// What the TLS configurations read from.
    pub fn resolver(&self) -> Arc<ReloadableCerts> {
        self.resolver.clone()
    }
}

impl ServedCerts {
    /// The handshakes that start from now on use the files as they are, at every listener.
    pub fn publish(&self) {
        self.state().publish();
    }

    /// The certificates of one more listener. There are none at first.
    pub fn listener(self: &Arc<Self>) -> ListenerCerts {
        let resolver = Arc::new(ReloadableCerts::new(CertStore::new()));
        let mut state = self.state();
        state.resolvers.push(resolver.clone());
        ListenerCerts { all: self.clone(), shelf: state.book.add_shelf(), resolver }
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn list(&self) -> Listing {
        self.state().book.list()
    }

    pub fn show(&self, name: &str, transaction: bool) -> Option<(Status, Option<Details>)> {
        self.state().book.show(name, transaction)
    }

    pub fn new_file(&self, name: &str) -> Result<String, String> {
        self.state().book.new_file(name)
    }

    /// `set ssl cert`: `payload` is a PEM with the certificate chain and the key. It is checked
    /// here, before the transaction takes it, so a broken payload changes nothing.
    pub fn set(&self, name: &str, payload: &str) -> Result<String, String> {
        let mut certified = crate::cert::certified_from_pem(payload.as_bytes(), payload.as_bytes()).map_err(|e| match e {
            Error::Rustls(rustls::Error::InconsistentKeys(_)) => {
                format!("inconsistencies between private key and certificate loaded '{name}'.\n")
            }
            other => format!("Can't load the payload: {other}\n"),
        })?;
        let mut state = self.state();
        // What the configuration says of the file's OCSP outlives its content. A chain that brings
        // its own issuer needs no other.
        if let Some(old) = state.book.cert_of(name) {
            certified.ocsp_update = old.ocsp_update;
            if certified.key.cert.len() < 2 {
                certified.issuer = old.issuer.clone();
            }
        }
        state.book.set(name, certified)
    }

    /// `set ssl ocsp-response`: `text` is the base64 of a DER response. Its line breaks are not
    /// part of it; a text that is not base64 is refused and changes nothing.
    pub fn set_staple_base64(&self, text: &str, now: i64) -> Result<String, String> {
        use base64::Engine;
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(compact)
            .map_err(|_| "'set ssl ocsp-response' received invalid base64 encoded response.\n".to_string())?;
        self.set_staple_by_id(&der, now)
    }

    /// `set ssl ocsp-response`: `response` (DER) is stapled to the certificate it is for, found by
    /// its CertID. The new store is published as a renewed certificate is.
    pub fn set_staple_by_id(&self, response: &[u8], now: i64) -> Result<String, String> {
        let _changes = self.changes.lock().unwrap_or_else(|p| p.into_inner());
        let mut state = self.state();
        let (name, cert) = state.book.stapled_by_id(response, now)?;
        Self::replace_staple(&mut state, &name, cert)?;
        Ok("OCSP Response updated!\n".to_string())
    }

    /// Staples `response` to the certificate of the file `name` (the update of a response that the
    /// file already has). Published as [`set_staple_by_id`](Self::set_staple_by_id).
    pub fn set_staple(&self, name: &str, response: &[u8], now: i64) -> Result<String, String> {
        let _changes = self.changes.lock().unwrap_or_else(|p| p.into_inner());
        let mut state = self.state();
        let cert = state.book.stapled(name, response, now).map_err(|r| r.to_string())?;
        Self::replace_staple(&mut state, name, cert)?;
        Ok("OCSP Response updated!\n".to_string())
    }

    /// Gives the file `name` its new certificate, with the lines that use the file rebuilt first: a
    /// change that cannot be built for some listener changes nothing.
    fn replace_staple(state: &mut State, name: &str, cert: Arc<crate::cert::Certified>) -> Result<(), String> {
        let rebuilt = ServedCerts::crt_lists_with(state, name, &cert)?;
        state.book.replace_cert(name, cert);
        state.publish();
        ServedCerts::crt_publish(state, rebuilt);
        Ok(())
    }

    /// Whether some certificate asks for the update of its responses by itself.
    pub fn wants_ocsp_update(&self) -> bool {
        self.state().book.certs().iter().any(|(_, cert)| cert.ocsp_update)
    }

    /// The certificates that have an OCSP responder, for the automatic update.
    pub fn ocsp_candidates(&self) -> Vec<OcspCandidate> {
        let state = self.state();
        state
            .book
            .certs()
            .into_iter()
            .filter_map(|(name, cert)| {
                let chain = &cert.key.cert;
                let leaf = chain.first()?.as_ref().to_vec();
                let issuer = cert.issuer_der()?.as_ref().to_vec();
                let url = crate::ocsp_der::aia_ocsp_uri(&crate::ocsp_der::cert(&leaf)?)?;
                Some(OcspCandidate { name, leaf, issuer, url, expires: cert.staple.map(|g| g.expires()), wanted: cert.ocsp_update })
            })
            .collect()
    }

    /// Takes the stapled response off the certificate of `name`; it is served without one from then on.
    pub fn clear_staple(&self, name: &str) -> Result<(), String> {
        let _changes = self.changes.lock().unwrap_or_else(|p| p.into_inner());
        let mut state = self.state();
        let cert = state.book.unstapled(name)?;
        Self::replace_staple(&mut state, name, cert)
    }

    /// `update ssl ocsp-response <file>`: the file's response is asked for again at once. The
    /// update task makes the request; the answer comes in the listing, not in the reply.
    pub fn ask_update(&self, name: &str) -> Result<(), String> {
        let stapled = self.state().book.file_status(name);
        match stapled {
            None => Err("Unknown certificate! 'update ssl ocsp-response' expects an already known certificate file name.\n".to_string()),
            Some(_) if self.staples().iter().all(|r| r.path != name) => Err(
                "'update ssl ocsp-response' only works on certificates that already have a known OCSP response.\n".to_string(),
            ),
            Some(_) => {
                self.asked.lock().unwrap_or_else(|p| p.into_inner()).insert(name.to_string());
                Ok(())
            }
        }
    }

    /// The files asked for by [`ask_update`](Self::ask_update), which are taken: each is asked once.
    pub(crate) fn take_asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap_or_else(|p| p.into_inner())).into_iter().collect()
    }

    pub(crate) fn is_asked(&self) -> bool {
        !self.asked.lock().unwrap_or_else(|p| p.into_inner()).is_empty()
    }

    /// Records what the automatic update did for `name`.
    pub fn record_update(&self, name: &str, state: UpdateState) {
        self.updates.lock().unwrap_or_else(|p| p.into_inner()).insert(name.to_string(), state);
    }

    /// What the automatic update last did for `name`.
    pub fn update_state(&self, name: &str) -> Option<UpdateState> {
        self.updates.lock().unwrap_or_else(|p| p.into_inner()).get(name).copied()
    }

    /// Every certificate's automatic update, by name.
    pub fn update_states(&self) -> Vec<(String, UpdateState)> {
        self.updates.lock().unwrap_or_else(|p| p.into_inner()).iter().map(|(n, s)| (n.clone(), *s)).collect()
    }

    /// Every file whose certificate has a stapled response, in name order: what `show ssl ocsp-response`
    /// lists.
    pub fn staples(&self) -> Vec<StapleRow> {
        let state = self.state();
        state
            .book
            .certs()
            .into_iter()
            .filter_map(|(path, cert)| {
                let good = cert.staple?;
                let response = cert.key.ocsp.clone()?;
                let id = cert.cert_id()?;
                Some(StapleRow {
                    path,
                    cert_id_der: id.encode(),
                    name_hash: id.name_hash,
                    key_hash: id.key_hash,
                    serial: id.serial,
                    response_base64: base64_of(&response),
                    response,
                    this_update: good.this_update,
                    next_update: good.next_update,
                })
            })
            .collect()
    }

    /// `commit ssl cert`. Two things change: the stores of the listeners, and the lists of the crt-list
    /// lines that name the file. The stores are published first, then the lists. A handshake that
    /// starts between the two sees the new store with the old list. That is no risk to the client
    /// checks: whichever of them gives the certificate, it is one of the group whose configuration
    /// the handshake uses. A list that is replaced keeps every group's number.
    pub fn commit(&self, name: &str) -> Result<String, String> {
        let _changes = self.changes.lock().unwrap_or_else(|p| p.into_inner());
        let mut state = self.state();
        // The lines that name the file get the new certificate: their list is built first, so a
        // commit that cannot be built changes nothing.
        let rebuilt = ServedCerts::crt_preview(&state, name)?;
        let answer = state.book.commit(name)?;
        state.publish();
        ServedCerts::crt_publish(&state, rebuilt);
        Ok(answer)
    }

    pub fn abort(&self, name: &str) -> Result<String, String> {
        self.state().book.abort(name)
    }

    pub fn del(&self, name: &str) -> Result<String, String> {
        // A line may be between its two halves in `crt_add`: the file goes after they are done.
        let _changes = self.changes.lock().unwrap_or_else(|p| p.into_inner());
        self.state().book.del(name)
    }

    /// The certificate itself of the file `name`, without its chain.
    pub fn leaf(&self, name: &str) -> Option<Vec<u8>> {
        Some(self.state().book.cert_of(name)?.key.cert.first()?.to_vec())
    }

    /// Tokens may be checked with the file `name`.
    pub fn is_for_tokens(&self, name: &str) {
        self.for_tokens.lock().unwrap_or_else(|p| p.into_inner()).insert(name.to_owned());
    }

    /// Those files, with their certificates.
    pub fn for_tokens(&self) -> Vec<(String, Vec<u8>)> {
        let names = self.for_tokens.lock().unwrap_or_else(|p| p.into_inner()).clone();
        names.into_iter().filter_map(|name| self.leaf(&name).map(|der| (name, der))).collect()
    }

    /// Whether the book has the file `name` with a certificate (`Some(true)`), or as an empty file
    /// (`Some(false)`); `None`: there is no such file.
    pub fn crt_cert_status(&self, name: &str) -> Option<bool> {
        self.state().book.file_status(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A self-signed certificate for `name` with its key, both PEM, and its DER.
    fn pair(name: &str) -> (String, String, Vec<u8>) {
        let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("cert");
        (ck.cert.pem(), ck.signing_key.serialize_pem(), ck.cert.der().to_vec())
    }

    /// The DER of the certificate the listener serves for `name`.
    fn served_der(served: &ListenerCerts, name: &str) -> Option<Vec<u8>> {
        served.resolver().get().served_to_all(name).map(|ck| ck.cert[0].as_ref().to_vec())
    }

    /// The files of the process, and a listener.
    fn one_listener() -> (Arc<ServedCerts>, ListenerCerts) {
        let certs = Arc::new(ServedCerts::default());
        (certs.clone(), certs.listener())
    }

    fn serve(served: &ListenerCerts, name: &str, cert: &str, key: &str) {
        served.add(name, cert.as_bytes(), key.as_bytes(), &[]).unwrap();
        served.publish();
    }

    fn payload(cert: &str, key: &str) -> String {
        format!("{cert}{key}")
    }

    #[test]
    fn commit_changes_what_clients_get_and_abort_does_not() {
        let (cert_a, key_a, der_a) = pair("a.test");
        let (cert_b, key_b, der_b) = pair("a.test");
        let (certs, served) = one_listener();
        serve(&served, "a.pem", &cert_a, &key_a);
        assert_eq!(served_der(&served, "a.test"), Some(der_a.clone()));

        let b = payload(&cert_b, &key_b);
        assert_eq!(certs.set("a.pem", &b).unwrap(), "Transaction created for certificate a.pem!\n");
        assert_eq!(served_der(&served, "a.test"), Some(der_a.clone()), "set alone changes nothing");
        assert_eq!(certs.list().transaction.as_deref(), Some("a.pem"));

        assert_eq!(certs.abort("a.pem").unwrap(), "Transaction aborted for certificate 'a.pem'!\n");
        assert_eq!(served_der(&served, "a.test"), Some(der_a.clone()), "abort changes nothing");

        certs.set("a.pem", &b).unwrap();
        assert_eq!(certs.commit("a.pem").unwrap(), "Committing a.pem\nSuccess!\n");
        assert_eq!(served_der(&served, "a.test"), Some(der_b));
        assert!(certs.list().transaction.is_none());
    }

    #[test]
    fn a_broken_or_mismatched_payload_is_refused_and_changes_nothing() {
        let (cert_a, key_a, der_a) = pair("a.test");
        let (_, key_other, _) = pair("a.test");
        let (cert_b, _, _) = pair("a.test");
        let (certs, served) = one_listener();
        serve(&served, "a.pem", &cert_a, &key_a);

        let mismatch = certs.set("a.pem", &payload(&cert_b, &key_other)).unwrap_err();
        assert_eq!(mismatch, "inconsistencies between private key and certificate loaded 'a.pem'.\n");
        let broken = certs.set("a.pem", "-----BEGIN CERTIFICATE-----\nnot base64\n").unwrap_err();
        assert!(broken.starts_with("Can't load the payload: "), "{broken}");
        assert!(!broken.contains("not base64"), "errors do not repeat the payload");
        assert!(certs.list().transaction.is_none());
        assert_eq!(served_der(&served, "a.test"), Some(der_a));
    }

    #[test]
    fn one_transaction_at_a_time_and_only_for_existing_files() {
        let (cert_a, key_a, _) = pair("a.test");
        let (cert_b, key_b, _) = pair("b.test");
        let (certs, served) = one_listener();
        serve(&served, "a.pem", &cert_a, &key_a);
        serve(&served, "b.pem", &cert_a, &key_a);
        let b = payload(&cert_b, &key_b);

        assert_eq!(
            certs.set("nope.pem", &b).unwrap_err(),
            "Can't replace a certificate which is not referenced by the configuration!\n"
        );
        certs.set("a.pem", &b).unwrap();
        assert_eq!(
            certs.set("b.pem", &b).unwrap_err(),
            "The ongoing transaction is about 'a.pem' but you are trying to set 'b.pem'\n"
        );
        assert_eq!(
            certs.commit("b.pem").unwrap_err(),
            "The ongoing transaction is about 'a.pem' but you are trying to set 'b.pem'\n"
        );
        assert_eq!(
            certs.abort("b.pem").unwrap_err(),
            "The ongoing transaction is about 'a.pem' but you are trying to abort a transaction for 'b.pem'\n"
        );
        assert_eq!(
            certs.del("a.pem").unwrap_err(),
            "Can't remove the certificate: ongoing transaction for the certificate 'a.pem'\n"
        );
        assert_eq!(
            certs.set("a.pem", &b).unwrap(),
            "Transaction updated for certificate a.pem!\n"
        );
    }

    #[test]
    fn a_new_file_is_listed_and_not_served_until_it_is_used() {
        let (cert_c, key_c, _) = pair("c.test");
        let (certs, served) = one_listener();
        assert_eq!(certs.new_file("c.pem").unwrap(), "New empty certificate store 'c.pem'!\n");
        assert_eq!(certs.new_file("c.pem").unwrap_err(), "Certificate 'c.pem' already exists!\n");
        assert_eq!(certs.show("c.pem", false), Some((Status::Empty, None)));

        certs.set("c.pem", &payload(&cert_c, &key_c)).unwrap();
        certs.commit("c.pem").unwrap();
        assert_eq!(certs.show("c.pem", false).map(|s| s.0), Some(Status::Unused));
        assert_eq!(served_der(&served, "c.test"), None, "an unused file is not served");

        assert_eq!(certs.del("c.pem").unwrap(), "Certificate 'c.pem' deleted!\n");
        assert_eq!(
            certs.del("c.pem").unwrap_err(),
            "Can't remove the certificate: certificate 'c.pem' doesn't exist!\n"
        );
    }

    #[test]
    fn a_served_file_cannot_be_deleted() {
        let (cert_a, key_a, _) = pair("a.test");
        let (certs, served) = one_listener();
        serve(&served, "a.pem", &cert_a, &key_a);
        assert_eq!(
            certs.del("a.pem").unwrap_err(),
            "Can't remove the certificate: certificate 'a.pem' in use, can't be deleted!\n"
        );
    }

    /// By the order of the configuration, not of the alphabet; a new certificate for the first
    /// file does not change that.
    #[test]
    fn of_two_files_for_one_name_the_first_is_served() {
        let [(cert_1, key_1, der_1), (cert_2, key_2, _), (cert_3, key_3, der_3)] = [pair("a.test"), pair("a.test"), pair("a.test")];
        let (certs, served) = one_listener();
        serve(&served, "z.pem", &cert_1, &key_1);
        serve(&served, "b.pem", &cert_2, &key_2);
        assert_eq!(served_der(&served, "a.test"), Some(der_1));
        certs.set("z.pem", &payload(&cert_3, &key_3)).unwrap();
        certs.commit("z.pem").unwrap();
        assert_eq!(served_der(&served, "a.test"), Some(der_3));
    }

    #[test]
    fn who_asks_for_no_known_name_gets_the_default_certificate_or_none() {
        let (cert_a, key_a, der_a) = pair("a.test");
        let (cert_d, key_d, der_d) = pair("d.test");
        let (certs, served) = one_listener();
        serve(&served, "a.pem", &cert_a, &key_a);
        let default = |served: &ListenerCerts| served.resolver().get().default_der();
        assert_eq!(default(&served), None);
        served.set_default("a.pem");
        served.publish();
        assert_eq!(default(&served), Some(der_a));
        // It follows its file.
        certs.set("a.pem", &payload(&cert_d, &key_d)).unwrap();
        certs.commit("a.pem").unwrap();
        assert_eq!(default(&served), Some(der_d));
    }

    /// Each serves its own files, and a file of both changes for both.
    #[test]
    fn two_listeners_share_the_files_but_not_what_they_serve() {
        let [(cert_1, key_1, der_1), (cert_2, key_2, der_2), (cert_3, key_3, der_3)] = [pair("a.test"), pair("b.test"), pair("a.test")];
        let (certs, one) = one_listener();
        let two = certs.listener();
        serve(&one, "a.pem", &cert_1, &key_1);
        serve(&two, "a.pem", &cert_1, &key_1);
        serve(&two, "b.pem", &cert_2, &key_2);
        assert_eq!((served_der(&one, "a.test"), served_der(&one, "b.test")), (Some(der_1), None));
        assert_eq!(served_der(&two, "b.test"), Some(der_2));
        certs.set("a.pem", &payload(&cert_3, &key_3)).unwrap();
        certs.commit("a.pem").unwrap();
        assert_eq!(served_der(&one, "a.test"), Some(der_3.clone()));
        assert_eq!(served_der(&two, "a.test"), Some(der_3));
        assert_eq!(certs.list().files, ["a.pem", "b.pem"]);
    }

    /// `any.pem` has the very name, the site's own certificate only a wildcard.
    #[test]
    fn a_site_gets_the_certificate_it_was_given() {
        let [(cert_1, key_1, der_1), (cert_2, key_2, der_2)] = [pair("a.example.test"), pair("*.example.test")];
        let (_, served) = one_listener();
        serve(&served, "any.pem", &cert_1, &key_1);
        let sites = ["A.example.test".to_string(), "b.test".to_string()];
        assert_eq!(served.add("own.pem", cert_2.as_bytes(), key_2.as_bytes(), &sites).unwrap(), ["b.test"]);
        assert_eq!(served_der(&served, "a.example.test"), Some(der_1), "not before it is published");
        served.publish();
        assert_eq!(served_der(&served, "a.example.test"), Some(der_2.clone()));
        assert_eq!(served_der(&served, "c.example.test"), Some(der_2));
        assert!(!served.covers("b.test"));
    }
}
