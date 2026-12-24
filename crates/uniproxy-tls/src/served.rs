//! The certificates of the listeners, changed while they run. Every change builds a new
//! [`CertStore`] for each listener from the book and publishes it through [`ReloadableCerts`]: a
//! handshake that starts after the change uses the new store, and one that is in progress keeps
//! the store it started with. The book is behind a `Mutex` that only the admin endpoint and the
//! ACME task take; handshakes never touch it.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::book::{CertBook, Listing, Status};
use crate::cert::{CertStore, ReloadableCerts};
use crate::error::Error;
use crate::info::Details;
use crate::trust::Trust;

/// The certificate files of the process. The admin endpoint shows and changes them.
#[derive(Default)]
pub struct ServedCerts {
    state: Mutex<State>,
    /// Taken before `state` by every change of the crt-list lines and by a commit, so that they do
    /// not interleave. A change may take `state` again while it holds this (see `crt_add`).
    pub(crate) changes: Mutex<()>,
    /// The crt-list lines of each listener that has some, in the order they were registered.
    crt: std::sync::RwLock<Vec<std::sync::Arc<dyn crate::crt_control::CrtControl>>>,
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
        let certified = crate::cert::certified_from_pem(cert, key)?;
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
        let certified = crate::cert::certified_from_pem(payload.as_bytes(), payload.as_bytes()).map_err(|e| match e {
            Error::Rustls(rustls::Error::InconsistentKeys(_)) => {
                format!("inconsistencies between private key and certificate loaded '{name}'.\n")
            }
            other => format!("Can't load the payload: {other}\n"),
        })?;
        self.state().book.set(name, certified)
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
