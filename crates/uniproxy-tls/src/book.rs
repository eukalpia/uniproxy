//! The certificate files the listener knows, and the one transaction that may change a file.
//! The texts of the answers and the errors are those of `ssl_ckch.c` in HAProxy.
//!
//! A file is "served" when the configuration or ACME gives it to the listener. A new file
//! (`new ssl cert`) is kept but not served. A transaction holds a checked certificate for one
//! file until it is committed or aborted; the file keeps its old certificate until then. Only
//! one transaction exists at a time.

use std::collections::BTreeMap;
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
    /// Served by the listener.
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

#[derive(Default)]
struct File {
    /// When it came. Of two files with a certificate for one name the first is served.
    number: usize,
    /// The sites the configuration gives it to; none: it is one of many, for whoever it covers.
    sites: Vec<String>,
    served: bool,
    cert: Option<Arc<Certified>>,
}

struct Txn {
    name: String,
    cert: Arc<Certified>,
}

#[derive(Default)]
pub struct CertBook {
    files: BTreeMap<String, File>,
    /// Files so far, with those that are gone.
    count: usize,
    txn: Option<Txn>,
}

impl CertBook {
    /// Adds or replaces a file that is served, as the configuration and ACME do.
    pub fn add_served(&mut self, name: &str, cert: Certified, sites: &[String]) {
        let file = self.file(name);
        file.served = true;
        file.sites = sites.to_vec();
        file.cert = Some(Arc::new(cert));
    }

    /// The file `name`, which may be new.
    fn file(&mut self, name: &str) -> &mut File {
        self.count += 1;
        let number = self.count;
        self.files.entry(name.to_string()).or_insert_with(|| File { number, ..File::default() })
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
            let file = self.files.get(name)?;
            let status = match (&file.cert, file.served) {
                (None, _) => Status::Empty,
                (Some(_), true) => Status::Used,
                (Some(_), false) => Status::Unused,
            };
            (status, file.cert.clone())
        };
        let details = cert.map(|c| crate::info::describe(&c.key.cert[0]));
        Some((status, details))
    }

    /// `new ssl cert`: an empty file that is not served.
    pub fn new_file(&mut self, name: &str) -> Result<String, String> {
        if self.files.contains_key(name) {
            return Err(format!("Certificate '{name}' already exists!\n"));
        }
        self.file(name);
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
            file.cert = Some(txn.cert);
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
            Some(f) if f.served => Err(format!(
                "Can't remove the certificate: certificate '{name}' in use, can't be deleted!\n"
            )),
            Some(_) => {
                self.files.remove(name);
                Ok(format!("Certificate '{name}' deleted!\n"))
            }
        }
    }

    /// The store the listener serves: every served file that has a certificate.
    pub fn store(&self) -> CertStore {
        let mut store = CertStore::new();
        let mut files: Vec<&File> = self.files.values().filter(|f| f.served).collect();
        files.sort_unstable_by_key(|f| f.number);
        for file in files {
            if let Some(cert) = &file.cert {
                store.insert(cert, &file.sites);
            }
        }
        store
    }
}
