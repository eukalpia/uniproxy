//! Certificate files for `show|new|set|commit|abort|del ssl cert`. The backend keeps them; this
//! module says what the answers look like (ssl_ckch.c of HAProxy).

/// What `show ssl cert` lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertListing {
    /// The file a transaction is open on, if any; printed as `*<name>` under `# transaction`.
    pub transaction: Option<String>,
    pub files: Vec<String>,
}

/// The fields of one certificate, as `show ssl cert <file>` prints them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertDetails {
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub sans: String,
    pub algorithm: String,
    pub sha1: String,
    pub subject: String,
    pub issuer: String,
}

/// One file as `show ssl cert <file>` prints it. `details` is `None` when the file is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// `Empty`, `Uncommitted`, `Used` or `Unused`.
    pub status: &'static str,
    pub details: Option<CertDetails>,
    /// The crt-list lines that use the file, as `<list>:<line>`.
    pub crt_lists: Vec<String>,
}

/// The certificate files of a backend. Every method that changes a file returns HAProxy's text
/// for the answer, or for the error.
pub trait CertFiles {
    fn list(&self) -> CertListing;
    /// `transaction`: the file is named with a leading `*`, which shows the transaction on it.
    fn show(&self, name: &str, transaction: bool) -> Option<CertInfo>;
    fn new_file(&mut self, name: &str) -> Result<String, String>;
    /// `payload` is a PEM with the certificate chain and the private key. It is checked before
    /// anything changes, and it must never be part of an answer.
    fn set(&mut self, name: &str, payload: &str) -> Result<String, String>;
    fn commit(&mut self, name: &str) -> Result<String, String>;
    fn abort(&mut self, name: &str) -> Result<String, String>;
    fn del(&mut self, name: &str) -> Result<String, String>;
    /// The certificates that tokens are checked with (`show ssl jwt`).
    fn jwt(&self) -> Vec<String> {
        Vec::new()
    }
    /// Tokens are checked with `name` from now on, or no more (`add ssl jwt`, `del ssl jwt`).
    fn set_jwt(&mut self, name: &str, _on: bool) -> Result<String, String> {
        Err(format!("certificate '{name}' doesn't exist!"))
    }
}

/// The text of `show ssl cert` with no file.
pub fn render_list(list: &CertListing) -> String {
    let mut out = String::new();
    if let Some(name) = &list.transaction {
        out.push_str("# transaction\n");
        out.push_str(&format!("*{name}\n"));
    }
    out.push_str("# filename\n");
    for name in &list.files {
        out.push_str(name);
        out.push('\n');
    }
    out
}

/// The text of `show ssl cert <file>`. `shown` is the file name as the caller wrote it, with
/// the `*` of a transaction.
pub fn render_info(shown: &str, info: &CertInfo) -> String {
    let mut out = format!("Filename: {shown}\nStatus: {}\n", info.status);
    if !info.crt_lists.is_empty() {
        out.push_str(&format!("Crt-lists: {}\n", info.crt_lists.join(" ")));
    }
    if let Some(d) = &info.details {
        out.push_str(&cert_fields(d));
    }
    out
}

/// The lines that describe one certificate: the same in `show ssl cert` and `show ssl ca-file`.
pub fn cert_fields(d: &CertDetails) -> String {
    let mut out = format!("Serial: {}\n", d.serial);
    out.push_str(&format!("notBefore: {}\n", d.not_before));
    out.push_str(&format!("notAfter: {}\n", d.not_after));
    out.push_str(&format!("Subject Alternative Name: {}\n", d.sans));
    out.push_str(&format!("Algorithm: {}\n", d.algorithm));
    out.push_str(&format!("SHA1 FingerPrint: {}\n", d.sha1));
    out.push_str(&format!("Subject: {}\n", d.subject));
    out.push_str(&format!("Issuer: {}\n", d.issuer));
    out
}
