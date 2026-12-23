//! The certificates of the listener, changed while it runs. Every change builds a new
//! [`CertStore`] from the book and publishes it through [`ReloadableCerts`], as ACME does: a
//! handshake that starts after the change uses the new store, and one that is in progress keeps
//! the store it started with. The book is behind a `Mutex` that only the admin endpoint and the
//! ACME task take; handshakes never touch it.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::book::{CertBook, Listing, Status};
use crate::cert::{CertStore, ReloadableCerts};
use crate::error::Error;
use crate::info::Details;

pub struct ServedCerts {
    book: Mutex<CertBook>,
    resolver: Arc<ReloadableCerts>,
}

impl ServedCerts {
    /// The book of `resolver`'s certificates. It starts empty.
    pub fn new(resolver: Arc<ReloadableCerts>) -> ServedCerts {
        ServedCerts { book: Mutex::new(CertBook::default()), resolver }
    }

    /// No certificates at all: for an admin endpoint without HTTPS.
    pub fn empty() -> ServedCerts {
        ServedCerts::new(Arc::new(ReloadableCerts::new(CertStore::new())))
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

    /// The resolver the TLS configurations read from.
    pub fn resolver(&self) -> Arc<ReloadableCerts> {
        self.resolver.clone()
    }

    fn book(&self) -> MutexGuard<'_, CertBook> {
        self.book.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Takes the certificate in PEM `cert` (chain) with its key `key` under the name `name`, for
    /// the configured files and for ACME. Replaces a file of the same name. `sites`: those that
    /// the configuration gives it to; returned are the ones it does not cover, for which it will
    /// not be served. It is served after [`publish`](Self::publish).
    pub fn add_served(&self, name: &str, cert: &[u8], key: &[u8], sites: &[String]) -> Result<Vec<String>, Error> {
        let certified = crate::cert::certified_from_pem(cert, key)?;
        let others = sites.iter().filter(|s| !certified.covers(s)).cloned().collect();
        self.book().add_served(name, certified, sites);
        Ok(others)
    }

    /// The handshakes that start from now on use the files as they are.
    pub fn publish(&self) {
        self.resolver.replace(self.book().store());
    }

    pub fn list(&self) -> Listing {
        self.book().list()
    }

    pub fn show(&self, name: &str, transaction: bool) -> Option<(Status, Option<Details>)> {
        self.book().show(name, transaction)
    }

    pub fn new_file(&self, name: &str) -> Result<String, String> {
        self.book().new_file(name)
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
        self.book().set(name, certified)
    }

    pub fn commit(&self, name: &str) -> Result<String, String> {
        let answer = self.book().commit(name)?;
        self.publish();
        Ok(answer)
    }

    pub fn abort(&self, name: &str) -> Result<String, String> {
        self.book().abort(name)
    }

    pub fn del(&self, name: &str) -> Result<String, String> {
        self.book().del(name)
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
    fn served_der(served: &ServedCerts, name: &str) -> Option<Vec<u8>> {
        served.resolver().get().served_to_all(name).map(|ck| ck.cert[0].as_ref().to_vec())
    }

    fn serve(served: &ServedCerts, name: &str, cert: &str, key: &str) {
        served.add_served(name, cert.as_bytes(), key.as_bytes(), &[]).unwrap();
        served.publish();
    }

    fn payload(cert: &str, key: &str) -> String {
        format!("{cert}{key}")
    }

    #[test]
    fn commit_changes_what_clients_get_and_abort_does_not() {
        let (cert_a, key_a, der_a) = pair("a.test");
        let (cert_b, key_b, der_b) = pair("a.test");
        let served = ServedCerts::empty();
        serve(&served, "a.pem", &cert_a, &key_a);
        assert_eq!(served_der(&served, "a.test"), Some(der_a.clone()));

        let b = payload(&cert_b, &key_b);
        assert_eq!(served.set("a.pem", &b).unwrap(), "Transaction created for certificate a.pem!\n");
        assert_eq!(served_der(&served, "a.test"), Some(der_a.clone()), "set alone changes nothing");
        assert_eq!(served.list().transaction.as_deref(), Some("a.pem"));

        assert_eq!(served.abort("a.pem").unwrap(), "Transaction aborted for certificate 'a.pem'!\n");
        assert_eq!(served_der(&served, "a.test"), Some(der_a.clone()), "abort changes nothing");

        served.set("a.pem", &b).unwrap();
        assert_eq!(served.commit("a.pem").unwrap(), "Committing a.pem\nSuccess!\n");
        assert_eq!(served_der(&served, "a.test"), Some(der_b));
        assert!(served.list().transaction.is_none());
    }

    #[test]
    fn a_broken_or_mismatched_payload_is_refused_and_changes_nothing() {
        let (cert_a, key_a, der_a) = pair("a.test");
        let (_, key_other, _) = pair("a.test");
        let (cert_b, _, _) = pair("a.test");
        let served = ServedCerts::empty();
        serve(&served, "a.pem", &cert_a, &key_a);

        let mismatch = served.set("a.pem", &payload(&cert_b, &key_other)).unwrap_err();
        assert_eq!(mismatch, "inconsistencies between private key and certificate loaded 'a.pem'.\n");
        let broken = served.set("a.pem", "-----BEGIN CERTIFICATE-----\nnot base64\n").unwrap_err();
        assert!(broken.starts_with("Can't load the payload: "), "{broken}");
        assert!(!broken.contains("not base64"), "errors do not repeat the payload");
        assert!(served.list().transaction.is_none());
        assert_eq!(served_der(&served, "a.test"), Some(der_a));
    }

    #[test]
    fn one_transaction_at_a_time_and_only_for_existing_files() {
        let (cert_a, key_a, _) = pair("a.test");
        let (cert_b, key_b, _) = pair("b.test");
        let served = ServedCerts::empty();
        serve(&served, "a.pem", &cert_a, &key_a);
        serve(&served, "b.pem", &cert_a, &key_a);
        let b = payload(&cert_b, &key_b);

        assert_eq!(
            served.set("nope.pem", &b).unwrap_err(),
            "Can't replace a certificate which is not referenced by the configuration!\n"
        );
        served.set("a.pem", &b).unwrap();
        assert_eq!(
            served.set("b.pem", &b).unwrap_err(),
            "The ongoing transaction is about 'a.pem' but you are trying to set 'b.pem'\n"
        );
        assert_eq!(
            served.commit("b.pem").unwrap_err(),
            "The ongoing transaction is about 'a.pem' but you are trying to set 'b.pem'\n"
        );
        assert_eq!(
            served.abort("b.pem").unwrap_err(),
            "The ongoing transaction is about 'a.pem' but you are trying to abort a transaction for 'b.pem'\n"
        );
        assert_eq!(
            served.del("a.pem").unwrap_err(),
            "Can't remove the certificate: ongoing transaction for the certificate 'a.pem'\n"
        );
        assert_eq!(
            served.set("a.pem", &b).unwrap(),
            "Transaction updated for certificate a.pem!\n"
        );
    }

    #[test]
    fn a_new_file_is_listed_and_not_served_until_it_is_used() {
        let (cert_c, key_c, _) = pair("c.test");
        let served = ServedCerts::empty();
        assert_eq!(served.new_file("c.pem").unwrap(), "New empty certificate store 'c.pem'!\n");
        assert_eq!(served.new_file("c.pem").unwrap_err(), "Certificate 'c.pem' already exists!\n");
        assert_eq!(served.show("c.pem", false), Some((Status::Empty, None)));

        served.set("c.pem", &payload(&cert_c, &key_c)).unwrap();
        served.commit("c.pem").unwrap();
        assert_eq!(served.show("c.pem", false).map(|s| s.0), Some(Status::Unused));
        assert_eq!(served_der(&served, "c.test"), None, "an unused file is not served");

        assert_eq!(served.del("c.pem").unwrap(), "Certificate 'c.pem' deleted!\n");
        assert_eq!(
            served.del("c.pem").unwrap_err(),
            "Can't remove the certificate: certificate 'c.pem' doesn't exist!\n"
        );
    }

    #[test]
    fn a_served_file_cannot_be_deleted() {
        let (cert_a, key_a, _) = pair("a.test");
        let served = ServedCerts::empty();
        serve(&served, "a.pem", &cert_a, &key_a);
        assert_eq!(
            served.del("a.pem").unwrap_err(),
            "Can't remove the certificate: certificate 'a.pem' in use, can't be deleted!\n"
        );
    }

    /// By the order of the configuration, not of the alphabet; a new certificate for the first
    /// file does not change that.
    #[test]
    fn of_two_files_for_one_name_the_first_is_served() {
        let [(cert_1, key_1, der_1), (cert_2, key_2, _), (cert_3, key_3, der_3)] = [pair("a.test"), pair("a.test"), pair("a.test")];
        let served = ServedCerts::empty();
        serve(&served, "z.pem", &cert_1, &key_1);
        serve(&served, "b.pem", &cert_2, &key_2);
        assert_eq!(served_der(&served, "a.test"), Some(der_1));
        served.set("z.pem", &payload(&cert_3, &key_3)).unwrap();
        served.commit("z.pem").unwrap();
        assert_eq!(served_der(&served, "a.test"), Some(der_3));
    }

    /// `any.pem` has the very name, the site's own certificate only a wildcard.
    #[test]
    fn a_site_gets_the_certificate_it_was_given() {
        let [(cert_1, key_1, der_1), (cert_2, key_2, der_2)] = [pair("a.example.test"), pair("*.example.test")];
        let served = ServedCerts::empty();
        serve(&served, "any.pem", &cert_1, &key_1);
        let sites = ["A.example.test".to_string(), "b.test".to_string()];
        assert_eq!(served.add_served("own.pem", cert_2.as_bytes(), key_2.as_bytes(), &sites).unwrap(), ["b.test"]);
        assert_eq!(served_der(&served, "a.example.test"), Some(der_1), "not before it is published");
        served.publish();
        assert_eq!(served_der(&served, "a.example.test"), Some(der_2.clone()));
        assert_eq!(served_der(&served, "c.example.test"), Some(der_2));
        assert!(!served.covers("b.test"));
    }
}
