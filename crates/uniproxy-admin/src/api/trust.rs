//! The CA files and the CRL files of client authentication, for `show|new|set|add|commit|abort|del
//! ssl ca-file|crl-file`. The book and its transactions are kept by `uniproxy-tls`; this maps them
//! to the API's types.

use uniproxy_api::{CrlDetails, FileKind, TrustFiles, TrustInfo, TrustItem, TrustListing};
use uniproxy_tls::{CrlDetails as TlsCrl, TrustFile, TrustItem as TlsItem, TrustKind, TrustListing as TlsListing};

use super::Api;
use super::certs::details_of;

fn kind_of(kind: FileKind) -> TrustKind {
    match kind {
        FileKind::Ca => TrustKind::Ca,
        FileKind::Crl => TrustKind::Crl,
    }
}

impl TrustFiles for Api<'_> {
    fn list(&self, kind: FileKind) -> TrustListing {
        let TlsListing { transaction, files } = self.admin.certs.list_trust(kind_of(kind));
        TrustListing { transaction, files }
    }

    fn show(&self, kind: FileKind, name: &str, transaction: bool) -> Option<TrustInfo> {
        let TrustFile { status, items } = self.admin.certs.show_trust(kind_of(kind), name, transaction)?;
        let items = items
            .into_iter()
            .map(|item| match item {
                TlsItem::Cert(d) => TrustItem::Cert(details_of(d)),
                TlsItem::Crl(c) => TrustItem::Crl(crl_of(c)),
            })
            .collect();
        Some(TrustInfo { status: status.as_str(), items })
    }

    fn new_file(&mut self, kind: FileKind, name: &str) -> Result<String, String> {
        self.admin.certs.new_trust(kind_of(kind), name)
    }

    fn set(&mut self, kind: FileKind, name: &str, payload: &str, add: bool) -> Result<String, String> {
        self.admin.certs.set_trust(kind_of(kind), name, payload, add)
    }

    fn commit(&mut self, kind: FileKind, name: &str) -> Result<String, String> {
        self.admin.certs.commit_trust(kind_of(kind), name)
    }

    fn abort(&mut self, kind: FileKind, name: &str) -> Result<String, String> {
        self.admin.certs.abort_trust(kind_of(kind), name)
    }

    fn del(&mut self, kind: FileKind, name: &str) -> Result<String, String> {
        self.admin.certs.del_trust(kind_of(kind), name)
    }
}

fn crl_of(c: TlsCrl) -> CrlDetails {
    CrlDetails {
        version: c.version,
        signature: c.signature,
        issuer: c.issuer,
        last_update: c.last_update,
        next_update: c.next_update,
        revoked: c.revoked,
    }
}
