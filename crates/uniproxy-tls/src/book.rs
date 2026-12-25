//! The certificate files the process knows, which listener serves which of them, and the one
//! transaction that may change a file. The texts of the answers and the errors are those of
//! `ssl_ckch.c` in HAProxy.
//!
//! A file is "served" when the configuration or ACME gives it to a listener. A new file
//! (`new ssl cert`) is kept but not served. A transaction holds a checked certificate for one
//! file until it is committed or aborted; the file keeps its old certificate until then. Only
//! one transaction exists at a time.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::cert::{CertStore, Certified};
use crate::info::Details;

/// HAProxy's `Status:` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// No certificate is loaded in the file.
    Empty,
    /// The transaction holds a certificate that is not committed.
    Uncommitted,
    /// Served by a listener.
    Used,
    /// Kept, but not served.
    Unused,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Empty => "Empty",
            Status::Uncommitted => "Uncommitted",
            Status::Used => "Used",
            Status::Unused => "Unused",
        }
    }
}

/// What `show ssl cert` lists: the transaction (if any) and every file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub transaction: Option<String>,
    pub files: Vec<String>,
}

/// The files that one listener serves.
#[derive(Default)]
struct Shelf {
    files: HashMap<String, Place>,
    /// The file whose certificate is for clients that ask for a name which none has.
    default: Option<String>,
}

struct Place {
    /// When it came. Of two files with a certificate for one name the first is served.
    number: usize,
    /// The sites the configuration gives it to; none: it is one of many, for whoever it covers.
    sites: Vec<String>,
}

struct Txn {
    name: String,
    cert: Arc<Certified>,
}

#[derive(Default)]
pub struct CertBook {
    /// The certificate of every file; a new file has none.
    files: BTreeMap<String, Option<Arc<Certified>>>,
    /// One for each listener.
    shelves: Vec<Shelf>,
    txn: Option<Txn>,
    /// The crt-list lines that use a file, as `<list>:<line>`. A file with a line is in use.
    users: BTreeMap<String, Vec<String>>,
}

impl CertBook {
    /// One more listener. It is told apart by the number returned.
    pub fn add_shelf(&mut self) -> usize {
        self.shelves.push(Shelf::default());
        self.shelves.len() - 1
    }

    /// The listener `shelf` serves the file `name`, as the configuration and ACME say. Replaces
    /// the certificate of a file that is there already.
    pub fn put(&mut self, shelf: usize, name: &str, cert: Certified, sites: &[String]) {
        self.files.insert(name.to_string(), Some(Arc::new(cert)));
        let files = &mut self.shelves[shelf].files;
        let number = files.len();
        files.entry(name.to_string()).or_insert(Place { number, sites: Vec::new() }).sites = sites.to_vec();
    }

    pub fn set_default(&mut self, shelf: usize, name: &str) {
        self.shelves[shelf].default = Some(name.to_string());
    }

    fn is_served(&self, name: &str) -> bool {
        self.shelves.iter().any(|s| s.files.contains_key(name)) || self.users.get(name).is_some_and(|u| !u.is_empty())
    }

    /// Whether the file exists, and has a certificate.
    pub(crate) fn file_status(&self, name: &str) -> Option<bool> {
        self.files.get(name).map(Option::is_some)
    }

    /// The certificate of a file that has one.
    pub(crate) fn cert_of(&self, name: &str) -> Option<Arc<Certified>> {
        self.files.get(name)?.clone()
    }

    /// Makes `name` a file with `cert` when there is no file of that name; the file of a crt-list
    /// line. `false`: the file was there, and keeps its content.
    pub(crate) fn register_line(&mut self, name: &str, cert: Certified) -> bool {
        if self.files.contains_key(name) {
            return false;
        }
        self.files.insert(name.to_string(), Some(Arc::new(cert)));
        true
    }

    /// The certificate of `name` with `response` stapled to it, as `staple` makes it. Nothing changes
    /// here: the caller replaces the file once the lists that use it are built.
    pub(crate) fn stapled(&self, name: &str, response: &[u8], now: i64) -> Result<Arc<Certified>, crate::ocsp::Refusal> {
        let cert = self.files.get(name).and_then(Option::as_ref).ok_or(crate::ocsp::Refusal::Malformed)?;
        cert.staple(response, now).map(Arc::new)
    }

    /// The file whose certificate `response` is for, with that certificate stapled to it. A file
    /// whose issuer is not in its chain is not one of them.
    pub(crate) fn stapled_by_id(&self, response: &[u8], now: i64) -> Result<(String, Arc<Certified>), String> {
        let mut last = None;
        for (name, cert) in self.certs() {
            match cert.staple(response, now) {
                Ok(stapled) => return Ok((name, Arc::new(stapled))),
                Err(crate::ocsp::Refusal::NoIssuer | crate::ocsp::Refusal::WrongCertId) => {}
                // A response that is for another certificate may fail the signature of this one's issuer.
                Err(crate::ocsp::Refusal::Signature | crate::ocsp::Refusal::Responder) => {}
                Err(refused) => last = Some(refused),
            }
        }
        Err(match last {
            Some(refused) => refused.to_string(),
            None => crate::ocsp::Refusal::WrongCertId.to_string(),
        })
    }

    /// The certificate of `name` without its stapled response.
    pub(crate) fn unstapled(&self, name: &str) -> Result<Arc<Certified>, String> {
        let cert = self.files.get(name).and_then(Option::as_ref).ok_or_else(|| format!("no certificate in '{name}'"))?;
        Ok(Arc::new(cert.unstapled()))
    }

    /// Gives the file `name` the certificate `cert`, as it is now served.
    pub(crate) fn replace_cert(&mut self, name: &str, cert: Arc<Certified>) {
        self.files.insert(name.to_string(), Some(cert));
    }

    /// Every file that has a certificate, in name order.
    pub(crate) fn certs(&self) -> Vec<(String, Arc<Certified>)> {
        self.files.iter().filter_map(|(name, cert)| Some((name.clone(), cert.clone()?))).collect()
    }

    /// The certificate that a transaction on `name` holds, which a commit would give the file.
    pub(crate) fn pending(&self, name: &str) -> Option<Arc<Certified>> {
        self.txn.as_ref().filter(|t| t.name == name).map(|t| t.cert.clone())
    }

    /// The crt-list lines that use each file, replaced as a whole.
    pub(crate) fn set_users(&mut self, users: BTreeMap<String, Vec<String>>) {
        self.users = users;
    }

    /// The crt-list lines that use `name`.
    pub(crate) fn users_of(&self, name: &str) -> Vec<String> {
        self.users.get(name).cloned().unwrap_or_default()
    }

    pub fn list(&self) -> Listing {
        Listing {
            transaction: self.txn.as_ref().map(|t| t.name.clone()),
            files: self.files.keys().cloned().collect(),
        }
    }

    /// The status and the details of a file, or of the transaction on it (`transaction`).
    /// `None` when there is no such file.
    pub fn show(&self, name: &str, transaction: bool) -> Option<(Status, Option<Details>)> {
        let (status, cert) = if transaction {
            match &self.txn {
                Some(t) if t.name == name => (Status::Uncommitted, Some(t.cert.clone())),
                _ => return None,
            }
        } else {
            let cert = self.files.get(name)?;
            let status = match cert {
                None => Status::Empty,
                Some(_) if self.is_served(name) => Status::Used,
                Some(_) => Status::Unused,
            };
            (status, cert.clone())
        };
        let details = cert.map(|c| crate::info::describe(&c.key.cert[0]));
        Some((status, details))
    }

    /// `new ssl cert`: an empty file that is not served.
    pub fn new_file(&mut self, name: &str) -> Result<String, String> {
        if self.files.contains_key(name) {
            return Err(format!("Certificate '{name}' already exists!\n"));
        }
        self.files.insert(name.to_string(), None);
        Ok(format!("New empty certificate store '{name}'!\n"))
    }

    /// `set ssl cert`: starts the transaction on `name`, or replaces the certificate of the one
    /// that is open. `cert` has been checked by the caller.
    pub fn set(&mut self, name: &str, cert: Certified) -> Result<String, String> {
        if let Some(t) = &self.txn
            && t.name != name
        {
            return Err(format!(
                "The ongoing transaction is about '{}' but you are trying to set '{name}'\n",
                t.name
            ));
        }
        if !self.files.contains_key(name) {
            return Err(
                "Can't replace a certificate which is not referenced by the configuration!\n".to_string(),
            );
        }
        let created = self.txn.is_none();
        self.txn = Some(Txn {
            name: name.to_string(),
            cert: Arc::new(cert),
        });
        Ok(if created {
            format!("Transaction created for certificate {name}!\n")
        } else {
            format!("Transaction updated for certificate {name}!\n")
        })
    }

    /// `commit ssl cert`: the file gets the certificate of the transaction, and the transaction
    /// ends. The caller publishes the new store.
    pub fn commit(&mut self, name: &str) -> Result<String, String> {
        let txn = match self.txn.take() {
            Some(t) if t.name == name => t,
            Some(t) => {
                let about = t.name.clone();
                self.txn = Some(t);
                return Err(format!(
                    "The ongoing transaction is about '{about}' but you are trying to set '{name}'\n"
                ));
            }
            None => return Err("No ongoing transaction! !\n".to_string()),
        };
        if let Some(file) = self.files.get_mut(name) {
            *file = Some(txn.cert);
        }
        Ok(format!("Committing {name}\nSuccess!\n"))
    }

    /// `abort ssl cert`: drops the transaction on `name`.
    pub fn abort(&mut self, name: &str) -> Result<String, String> {
        match &self.txn {
            None => Err("No ongoing transaction!\n".to_string()),
            Some(t) if t.name != name => Err(format!(
                "The ongoing transaction is about '{}' but you are trying to abort a transaction for '{name}'\n",
                t.name
            )),
            Some(_) => {
                self.txn = None;
                Ok(format!("Transaction aborted for certificate '{name}'!\n"))
            }
        }
    }

    /// `del ssl cert`: removes a file that is not served and has no transaction.
    pub fn del(&mut self, name: &str) -> Result<String, String> {
        if self.txn.as_ref().is_some_and(|t| t.name == name) {
            return Err(format!(
                "Can't remove the certificate: ongoing transaction for the certificate '{name}'\n"
            ));
        }
        match self.files.get(name) {
            None => Err(format!("Can't remove the certificate: certificate '{name}' doesn't exist!\n")),
            Some(_) if self.is_served(name) => Err(format!(
                "Can't remove the certificate: certificate '{name}' in use, can't be deleted!\n"
            )),
            Some(_) => {
                self.files.remove(name);
                Ok(format!("Certificate '{name}' deleted!\n"))
            }
        }
    }

    /// What a listener serves: every file of its shelf that has a certificate.
    pub fn store(&self, shelf: usize) -> CertStore {
        let mut store = CertStore::new();
        let shelf = &self.shelves[shelf];
        let cert = |name: &String| self.files.get(name).and_then(Option::as_ref);
        let mut files: Vec<_> = shelf.files.iter().collect();
        files.sort_unstable_by_key(|(_, place)| place.number);
        for (name, place) in files {
            if let Some(cert) = cert(name) {
                store.insert(cert, &place.sites);
                store.name(cert, name);
            }
        }
        if let Some(cert) = shelf.default.as_ref().and_then(cert) {
            store.set_default(cert);
            store.name(cert, shelf.default.as_deref().unwrap_or_default());
        }
        store
    }
}
