//! The CA files and the CRL files for `show|new|set|add|commit|abort|del ssl ca-file` and
//! `... ssl crl-file` (ssl_ckch.c of HAProxy). The backend keeps them; this module says what the
//! answers look like.

use crate::certs::CertDetails;

/// Which files a command is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Ca,
    Crl,
}

impl FileKind {
    /// `ca-file` or `crl-file`, as the command spells it.
    pub fn word(self) -> &'static str {
        match self {
            FileKind::Ca => "ca-file",
            FileKind::Crl => "crl-file",
        }
    }

    /// `CA` or `CRL`, as the texts of the messages spell it.
    pub fn label(self) -> &'static str {
        match self {
            FileKind::Ca => "CA",
            FileKind::Crl => "CRL",
        }
    }
}

/// The fields of one revocation list, as `show ssl crl-file` prints them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlDetails {
    pub version: u32,
    pub signature: String,
    pub issuer: String,
    pub last_update: String,
    pub next_update: String,
    pub revoked: usize,
}

/// One item of a file: a certificate of a CA file, or a list of a CRL file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustItem {
    Cert(CertDetails),
    Crl(CrlDetails),
}

/// One file as `show ssl ca-file|crl-file <name>` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInfo {
    /// `Used`, `Unused` or `Uncommitted` (the transaction on it).
    pub status: &'static str,
    pub items: Vec<TrustItem>,
}

/// What `show ssl ca-file|crl-file` lists: the transaction (name and count), then every file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustListing {
    pub transaction: Option<(String, usize)>,
    pub files: Vec<(String, usize)>,
}

/// The CA files and the CRL files of the backend. Every change returns HAProxy's text for the
/// answer, or for the error. A payload is PEM and is checked before anything changes.
pub trait TrustFiles {
    fn list(&self, kind: FileKind) -> TrustListing;
    /// `transaction`: the file is named with a leading `*`, which shows the transaction on it.
    fn show(&self, kind: FileKind, name: &str, transaction: bool) -> Option<TrustInfo>;
    fn new_file(&mut self, kind: FileKind, name: &str) -> Result<String, String>;
    /// `add`: the payload is added to the content of the transaction (or of the file);
    /// otherwise it replaces it.
    fn set(&mut self, kind: FileKind, name: &str, payload: &str, add: bool) -> Result<String, String>;
    fn commit(&mut self, kind: FileKind, name: &str) -> Result<String, String>;
    fn abort(&mut self, kind: FileKind, name: &str) -> Result<String, String>;
    fn del(&mut self, kind: FileKind, name: &str) -> Result<String, String>;
}

/// The text of `show ssl ca-file` and `show ssl crl-file` with no file. A CA file has its count of
/// certificates after its name, a CRL file has only its name, as HAProxy prints them.
pub fn render_list(list: &TrustListing, kind: FileKind) -> String {
    let line = |name: &str, count: usize| match kind {
        FileKind::Ca => format!("{name} - {count} certificate(s)\n"),
        FileKind::Crl => format!("{name}\n"),
    };
    let mut out = String::new();
    if let Some((name, count)) = &list.transaction {
        out.push_str("# transaction\n");
        out.push_str(&line(&format!("*{name}"), *count));
    }
    out.push_str("# filename\n");
    for (name, count) in &list.files {
        out.push_str(&line(name, *count));
    }
    out
}

/// The text of `show ssl ca-file|crl-file <name>`: its status and every item, or only the item
/// `index` (from 1; `None` when there is no such item, and then the text is empty).
/// `shown` is the file name as the caller wrote it, with the `*` of a transaction.
pub fn render_info(shown: &str, info: &TrustInfo, index: Option<usize>) -> String {
    let mut out = format!("Filename: {shown}\nStatus: {}\n", info.status);
    let picked: Vec<(usize, &TrustItem)> = match index {
        Some(i) => info.items.get(i.wrapping_sub(1)).map(|item| (i, item)).into_iter().collect(),
        None => info.items.iter().enumerate().map(|(n, item)| (n + 1, item)).collect(),
    };
    if index.is_some() && picked.is_empty() {
        return String::new();
    }
    for (n, item) in picked {
        match item {
            TrustItem::Cert(d) => {
                out.push_str(&format!("\nCertificate #{n}:\n"));
                out.push_str(&crate::certs::cert_fields(d));
            }
            TrustItem::Crl(d) => {
                out.push_str(&format!("\nCertificate Revocation List #{n}:\n"));
                out.push_str(&format!("Version {}\n", d.version));
                out.push_str(&format!("Signature Algorithm: {}\n", d.signature));
                out.push_str(&format!("Issuer: {}\n", d.issuer));
                out.push_str(&format!("Last Update: {}\n", d.last_update));
                if !d.next_update.is_empty() {
                    out.push_str(&format!("Next Update: {}\n", d.next_update));
                }
                out.push_str(&format!("Revoked Certificates: {}\n", d.revoked));
            }
        }
    }
    out
}
