//! The CA files and the CRL files of client authentication, changed while the proxy runs. A
//! transaction works as for certificates (`book.rs`): one per kind, checked before it is kept,
//! and a commit replaces the file for every listener that reads it. A commit first builds the new
//! configuration of each of them; if one cannot be built, nothing changes and the transaction stays.

use std::collections::BTreeMap;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, pem::PemObject};

use crate::book::Status;
use crate::error::Error;
use crate::faults::Ignored;
use crate::info::{self, Details};
use crate::live::LiveConfig;
use crate::params::{TlsParams, crls_from_pem};
use crate::served::ServedCerts;
use crate::server::{ClientAuthPem, server_config_client};
use crate::sigalgs::Certs;

/// Which files: the CA certificates that sign client certificates, or the revocation lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustKind {
    Ca,
    Crl,
}

impl TrustKind {
    /// `CA` or `CRL`, as the texts of the answers spell it.
    pub fn label(self) -> &'static str {
        match self {
            TrustKind::Ca => "CA",
            TrustKind::Crl => "CRL",
        }
    }
}

/// One item of a file as `show ssl ca-file` or `show ssl crl-file` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustItem {
    Cert(Details),
    Crl(CrlDetails),
}

/// The printed fields of one revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlDetails {
    pub version: u32,
    pub signature: String,
    pub issuer: String,
    pub last_update: String,
    /// Empty when the list has no next update.
    pub next_update: String,
    pub revoked: usize,
}

/// What `show ssl ca-file|crl-file <name>` shows: the status and each item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustFile {
    pub status: Status,
    pub items: Vec<TrustItem>,
}

/// What `show ssl ca-file|crl-file` lists: the transaction (name and count), then every file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustListing {
    pub transaction: Option<(String, usize)>,
    pub files: Vec<(String, usize)>,
}

#[derive(Default)]
pub(crate) struct Trust {
    ca: Store,
    crl: Store,
    /// Every listener with client authentication: its configuration, and what it is built from.
    listeners: Vec<Listener>,
}

/// The files of one kind: their PEM by name (empty for a new file), and the transaction.
#[derive(Default)]
struct Store {
    files: BTreeMap<String, Arc<[u8]>>,
    txn: Option<Txn>,
}

struct Txn {
    name: String,
    pem: Arc<[u8]>,
}

/// One listener with client authentication. A commit of one of its files builds its configuration
/// again from `resolver`, `alpn`, `params` and the files, and swaps it into `live`.
struct Listener {
    ca: String,
    crl: Option<String>,
    verify: Option<Vec<u8>>,
    required: bool,
    ignored: Ignored,
    ca_names: bool,
    resolver: Arc<dyn Certs>,
    alpn: Vec<Vec<u8>>,
    params: TlsParams,
    live: LiveConfig,
}

/// What a listener with client authentication needs: its files, and how it asks for clients.
pub struct ClientSetup<'a> {
    pub ca: (&'a str, &'a [u8]),
    pub crl: Option<(&'a str, &'a [u8])>,
    /// `ca-verify-file`: trusted for chains, not named to the client. Read when the listener is
    /// built; a commit of a CA file keeps it.
    pub verify: Option<&'a [u8]>,
    pub required: bool,
    /// Errors of certificates that keep nobody out.
    pub ignored: Ignored,
    pub ca_names: bool,
    pub alpn: &'a [&'a [u8]],
    pub params: &'a TlsParams,
}

impl Trust {
    fn store(&self, kind: TrustKind) -> &Store {
        match kind {
            TrustKind::Ca => &self.ca,
            TrustKind::Crl => &self.crl,
        }
    }

    fn store_mut(&mut self, kind: TrustKind) -> &mut Store {
        match kind {
            TrustKind::Ca => &mut self.ca,
            TrustKind::Crl => &mut self.crl,
        }
    }

    /// Whether a listener reads the file `name` of `kind`.
    fn used(&self, kind: TrustKind, name: &str) -> bool {
        self.listeners.iter().any(|l| match kind {
            TrustKind::Ca => l.ca == name,
            TrustKind::Crl => l.crl.as_deref() == Some(name),
        })
    }
}

impl Store {
    fn file(&self, name: &str) -> Arc<[u8]> {
        self.files.get(name).cloned().unwrap_or_else(|| Arc::from(&[][..]))
    }

    /// The content of `name`: the one kept, or `pem` when the name is new to the book.
    fn keep(&mut self, name: &str, pem: &[u8]) -> Arc<[u8]> {
        self.files.entry(name.to_string()).or_insert_with(|| Arc::from(pem)).clone()
    }
}

fn check(kind: TrustKind, pem: &[u8]) -> Result<usize, ()> {
    match kind {
        TrustKind::Ca => count_cas(pem),
        TrustKind::Crl => crls_from_pem(pem).map(|v| v.len()).map_err(|_| ()),
    }
}

/// The number of CA certificates in a PEM bundle. Each one must be a trust anchor, and there is
/// at least one: an empty file would trust nobody.
fn count_cas(pem: &[u8]) -> Result<usize, ()> {
    let mut roots = rustls::RootCertStore::empty();
    let mut n = 0;
    for der in CertificateDer::pem_slice_iter(pem) {
        let der = der.map_err(|_| ())?;
        roots.add(der).map_err(|_| ())?;
        n += 1;
    }
    if n == 0 { Err(()) } else { Ok(n) }
}

fn count(kind: TrustKind, pem: &[u8]) -> usize {
    check(kind, pem).unwrap_or(0)
}

impl ServedCerts {
    /// The committed PEM of a CA or CRL file that the process keeps by name (`new ssl ca-file`), for
    /// a line that names it. `None`: there is no such file, so a line reads it from disk.
    pub fn trust_pem(&self, kind: TrustKind, name: &str) -> Option<Arc<[u8]>> {
        self.state().trust.store(kind).files.get(name).cloned()
    }

    /// The certificates (DER) of all CA files that listeners check clients with, as they are now.
    pub fn client_issuers(&self) -> Vec<Vec<u8>> {
        let st = self.state();
        let files = st.trust.ca.files.values().map(|pem| &pem[..]).chain(st.trust.listeners.iter().filter_map(|l| l.verify.as_deref()));
        files.flat_map(|pem| CertificateDer::pem_slice_iter(pem).filter_map(Result::ok)).map(|c| c.as_ref().to_vec()).collect()
    }

    /// The configuration of a listener with client certificates, checked against the CA file and
    /// the revocation lists that `setup` names. A name that the book has keeps the content it has.
    /// The listener is registered, so that a commit of one of its files replaces its configuration.
    pub fn client_config(&self, resolver: Arc<dyn Certs>, setup: ClientSetup<'_>) -> Result<LiveConfig, Error> {
        let mut st = self.state();
        let trust = &mut st.trust;
        let ca_pem = trust.ca.keep(setup.ca.0, setup.ca.1);
        let crl_pem = setup.crl.map(|(name, pem)| (name, trust.crl.keep(name, pem)));
        let alpn: Vec<&[u8]> = setup.alpn.to_vec();
        let cfg = server_config_client(
            resolver.clone(),
            &alpn,
            setup.params,
            ClientAuthPem {
                ca_pem: &ca_pem,
                required: setup.required,
                crl_pem: crl_pem.as_ref().map(|(_, p)| &p[..]),
                verify_pem: setup.verify,
                ignored: setup.ignored,
            },
            setup.ca_names,
        )?;
        let live = LiveConfig::new(cfg);
        trust.listeners.push(Listener {
            ca: setup.ca.0.to_string(),
            crl: setup.crl.map(|(name, _)| name.to_string()),
            verify: setup.verify.map(<[u8]>::to_vec),
            required: setup.required,
            ignored: setup.ignored,
            ca_names: setup.ca_names,
            resolver,
            alpn: setup.alpn.iter().map(|p| p.to_vec()).collect(),
            params: setup.params.clone(),
            live: live.clone(),
        });
        Ok(live)
    }

    pub fn list_trust(&self, kind: TrustKind) -> TrustListing {
        let st = self.state();
        let store = st.trust.store(kind);
        TrustListing {
            transaction: store.txn.as_ref().map(|t| (t.name.clone(), count(kind, &t.pem))),
            files: store.files.iter().map(|(n, pem)| (n.clone(), count(kind, pem))).collect(),
        }
    }

    /// The status and the items of a file, or of the transaction on it (`transaction`).
    pub fn show_trust(&self, kind: TrustKind, name: &str, transaction: bool) -> Option<TrustFile> {
        let st = self.state();
        let (status, pem) = if transaction {
            match &st.trust.store(kind).txn {
                Some(t) if t.name == name => (Status::Uncommitted, t.pem.clone()),
                _ => return None,
            }
        } else {
            let pem = st.trust.store(kind).files.get(name)?.clone();
            let status = if st.trust.used(kind, name) { Status::Used } else { Status::Unused };
            (status, pem)
        };
        let items = match kind {
            TrustKind::Ca => CertificateDer::pem_slice_iter(&pem)
                .filter_map(Result::ok)
                .map(|der| TrustItem::Cert(info::describe(&der)))
                .collect(),
            TrustKind::Crl => crls_from_pem(&pem)
                .unwrap_or_default()
                .iter()
                .map(|der| TrustItem::Crl(crate::crl_info::describe(der.as_ref())))
                .collect(),
        };
        Some(TrustFile { status, items })
    }

    /// `new ssl ca-file|crl-file`: an empty file that no listener reads.
    pub fn new_trust(&self, kind: TrustKind, name: &str) -> Result<String, String> {
        let label = kind.label();
        let mut st = self.state();
        let store = st.trust.store_mut(kind);
        if store.files.contains_key(name) {
            return Err(format!("{label} file '{name}' already exists!\n"));
        }
        store.files.insert(name.to_string(), Arc::from(&[][..]));
        Ok(format!("New {label} file created '{name}'!\n"))
    }

    /// `set` (`add` = false) and `add`: the transaction on `name` gets `payload` (added to its
    /// content for `add`). The payload is checked first; a bad one changes nothing.
    pub fn set_trust(&self, kind: TrustKind, name: &str, payload: &str, add: bool) -> Result<String, String> {
        let label = kind.label();
        let mut st = self.state();
        let store = st.trust.store_mut(kind);
        if let Some(t) = &store.txn
            && t.name != name
        {
            return Err(format!("The ongoing transaction is about '{}' but you are trying to set '{name}'\n", t.name));
        }
        if !store.files.contains_key(name) {
            return Err(format!("Can't replace a {label} file which is not referenced by the configuration!\n"));
        }
        let mut text = Vec::new();
        if add {
            let base = store.txn.as_ref().map_or_else(|| store.file(name), |t| t.pem.clone());
            text.extend_from_slice(&base);
            if !text.ends_with(b"\n") && !text.is_empty() {
                text.push(b'\n');
            }
        }
        text.extend_from_slice(payload.as_bytes());
        if check(kind, &text).is_err() {
            return Err("Invalid payload\n".to_string());
        }
        let created = store.txn.is_none();
        store.txn = Some(Txn { name: name.to_string(), pem: Arc::from(text) });
        Ok(if created {
            format!("transaction created for {label} {name}!\n")
        } else {
            format!("transaction updated for {label} {name}!\n")
        })
    }

    /// `commit`: builds the configuration of every listener that reads the file with the new content,
    /// and only when all of them build, swaps them in and replaces the file.
    pub fn commit_trust(&self, kind: TrustKind, name: &str) -> Result<String, String> {
        let mut st = self.state();
        let trust = &mut st.trust;
        let pem = match &trust.store(kind).txn {
            None => return Err(format!("No ongoing transaction! !\nCan't commit {name}!\n")),
            Some(t) if t.name != name => {
                let about = &t.name;
                return Err(format!(
                    "The ongoing transaction is about '{about}' but you are trying to set '{name}'\nCan't commit {name}!\n"
                ));
            }
            Some(t) => t.pem.clone(),
        };
        let mut built = Vec::new();
        for l in &trust.listeners {
            let affected = match kind {
                TrustKind::Ca => l.ca == name,
                TrustKind::Crl => l.crl.as_deref() == Some(name),
            };
            if !affected {
                continue;
            }
            let ca = if kind == TrustKind::Ca { pem.clone() } else { trust.ca.file(&l.ca) };
            let crl = l.crl.as_ref().map(|c| if kind == TrustKind::Crl { pem.clone() } else { trust.crl.file(c) });
            let alpn: Vec<&[u8]> = l.alpn.iter().map(Vec::as_slice).collect();
            let client =
                ClientAuthPem { ca_pem: &ca, required: l.required, crl_pem: crl.as_deref(), verify_pem: l.verify.as_deref(), ignored: l.ignored };
            let cfg = server_config_client(l.resolver.clone(), &alpn, &l.params, client, l.ca_names)
                .map_err(|e| format!("Can't commit {name}!\n{e}\n"))?;
            built.push((l.live.clone(), cfg));
        }
        for (live, cfg) in built {
            live.set(cfg);
        }
        let store = trust.store_mut(kind);
        store.files.insert(name.to_string(), pem);
        store.txn = None;
        Ok(format!("Committing {name}\nSuccess!\n"))
    }

    pub fn abort_trust(&self, kind: TrustKind, name: &str) -> Result<String, String> {
        let mut st = self.state();
        let store = st.trust.store_mut(kind);
        match &store.txn {
            None => Err("No ongoing transaction!\n".to_string()),
            Some(t) if t.name != name => Err(format!(
                "The ongoing transaction is about '{}' but you are trying to abort a transaction for '{name}'\n",
                t.name
            )),
            Some(_) => {
                store.txn = None;
                Ok(format!("Transaction aborted for certificate '{name}'!\n"))
            }
        }
    }

    /// `del`: a file that no listener reads and that has no transaction.
    pub fn del_trust(&self, kind: TrustKind, name: &str) -> Result<String, String> {
        let label = kind.label();
        // A group of a crt-list is built from these files: it waits for a change in progress.
        let _changes = self.changes.lock().unwrap_or_else(|p| p.into_inner());
        let mut st = self.state();
        if st.trust.store(kind).txn.as_ref().is_some_and(|t| t.name == name) {
            return Err(format!("Can't remove the {label} file: ongoing transaction for the {label} file '{name}'\n"));
        }
        if !st.trust.store(kind).files.contains_key(name) {
            return Err(format!("Can't remove the {label} file: {label} file '{name}' doesn't exist!\n"));
        }
        if st.trust.used(kind, name) {
            return Err(format!("Can't remove the {label} file: {label} file '{name}' in use, can't be deleted!\n"));
        }
        st.trust.store_mut(kind).files.remove(name);
        Ok(format!("{label} file '{name}' deleted!\n"))
    }
}
