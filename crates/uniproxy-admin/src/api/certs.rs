//! The certificate files of the listener, for `show|new|set|commit|abort|del ssl cert`. The
//! book and its transaction are kept by `uniproxy-tls`; this maps them to the API's types.

use uniproxy_api::{CertDetails, CertFiles, CertInfo, CertListing};
use uniproxy_tls::Details;

use super::Api;

impl CertFiles for Api<'_> {
    fn list(&self) -> CertListing {
        let l = self.admin.certs.list();
        CertListing { transaction: l.transaction, files: l.files }
    }

    fn show(&self, name: &str, transaction: bool) -> Option<CertInfo> {
        let (status, details) = self.admin.certs.show(name, transaction)?;
        let crt_lists = self.admin.certs.crt_users(name);
        Some(CertInfo { status: status.as_str(), details: details.map(details_of), crt_lists })
    }

    fn new_file(&mut self, name: &str) -> Result<String, String> {
        self.admin.certs.new_file(name)
    }

    fn set(&mut self, name: &str, payload: &str) -> Result<String, String> {
        self.admin.certs.set(name, payload)
    }

    fn commit(&mut self, name: &str) -> Result<String, String> {
        let said = self.admin.certs.commit(name)?;
        // The rules check tokens with the new certificate too.
        let renewed = self.admin.certs.leaf(name).map_or(Ok(()), |der| self.admin.lists.token_keys().renew(name, &der));
        Ok(match renewed {
            Ok(()) => said,
            Err(e) => format!("{said}\nWarning: '{name}' is not used for JWT validation any more: {e}"),
        })
    }

    fn abort(&mut self, name: &str) -> Result<String, String> {
        self.admin.certs.abort(name)
    }

    fn del(&mut self, name: &str) -> Result<String, String> {
        if self.jwt().iter().any(|used| used == name) {
            return Err(format!("certificate '{name}' in use for JWT validation, can't be deleted!"));
        }
        self.admin.certs.del(name)
    }

    fn jwt(&self) -> Vec<String> {
        self.admin.lists.token_keys().names()
    }

    fn set_jwt(&mut self, name: &str, on: bool) -> Result<String, String> {
        let keys = self.admin.lists.token_keys();
        // (What was taken away is given back as it was.)
        if !keys.switch(name, on) {
            let der = self.admin.certs.leaf(name).ok_or_else(|| format!("certificate '{name}' doesn't exist!"))?;
            if on {
                keys.add(name, &der).map_err(|e| format!("certificate '{name}': {e}"))?;
            }
        }
        Ok(String::new())
    }
}

pub(super) fn details_of(d: Details) -> CertDetails {
    CertDetails {
        serial: d.serial,
        not_before: d.not_before,
        not_after: d.not_after,
        sans: d.sans,
        algorithm: d.algorithm,
        sha1: d.sha1,
        subject: d.subject,
        issuer: d.issuer,
    }
}
