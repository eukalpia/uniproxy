//! The crt-list lines of one listener at run time: `add ssl crt-list` takes what the process already
//! holds (the certificate, the CA and the CRL, all in memory: nothing is read from the disk, so a
//! token holder cannot probe paths, and it works after privileges are dropped) and builds the line's
//! option group when it is new; `del`, `show` and `show ssl sni` are the registry's own.

use std::sync::{Arc, Mutex};

use uniproxy_tls::{CrtControl, CrtRouter, CrtShared, CertWords, LineInput, ServedCerts, SniRow, TrustKind};

use super::{Effective, HTTP3_OPTIONS, Inherit, build, effective};

/// The crt-list lines of one listener, as the runtime commands see them.
pub(crate) struct Control {
    pub(crate) all: Arc<ServedCerts>,
    /// The number of the listener in the registry.
    pub(crate) listener: usize,
    pub(crate) shared: Arc<CrtShared>,
    pub(crate) router: Arc<CrtRouter>,
    pub(crate) inherit: Inherit,
    pub(crate) own: Effective,
    /// `groups[g - 1]` is the effective options of group `g`.
    pub(crate) groups: Mutex<Vec<Effective>>,
    /// `listen.http3` is set: option lines are refused.
    pub(crate) http3: bool,
    /// The hosts of the sites with client certificates: no line of another group may take them.
    pub(crate) client_sites: Vec<String>,
}

impl CrtControl for Control {
    fn files(&self) -> Vec<String> {
        self.all.crt_files(self.listener)
    }

    fn del_check(&self, file: &str, spec: &str) -> Result<(), String> {
        self.all.crt_del_check(self.listener, file, spec)
    }

    fn lines(&self, file: &str, numbered: bool) -> Option<Vec<String>> {
        self.all.crt_lines(self.listener, file, numbered)
    }

    fn add(&self, file: &str, line: &str) -> Result<usize, String> {
        if !self.files().iter().any(|f| f == file) {
            return Err(format!("crt-list '{file}' does not exist!"));
        }
        let parsed = uniproxy_tls::parse_crt_list(line)
            .map_err(|errors| errors.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>().join("; "))?;
        let [parsed] = parsed.lines.as_slice() else {
            return Err("only one line of payload is supported!".into());
        };
        if parsed.own != CertWords::default() {
            return Err("key, ocsp, issuer, ocsp-update and jwt are not supported here: the certificate must be loaded already \
                 (new ssl cert, set, commit; then set ssl ocsp-response, add ssl jwt)"
                .into());
        }
        match self.all.crt_cert_status(&parsed.file) {
            None => return Err(format!("certificate '{}' does not exist!", parsed.file)),
            Some(false) => return Err(format!("certificate '{}' is empty!", parsed.file)),
            Some(true) => {}
        }
        for (kind, name) in [(TrustKind::Ca, parsed.tls.ca_file.as_deref()), (TrustKind::Ca, parsed.tls.ca_verify.as_deref()), (TrustKind::Crl, parsed.tls.crl_file.as_deref())] {
            if let Some(name) = name
                && self.all.trust_pem(kind, name).is_none()
            {
                return Err(format!("{} file '{name}' does not exist!", kind.label()));
            }
        }
        if let Some(why) = self.inherit.refuses(&parsed.tls) {
            return Err(why);
        }
        let eff = effective(&parsed.tls, &self.own).map_err(|f| f.english().to_string())?;
        if self.http3 && eff != self.own {
            return Err(HTTP3_OPTIONS.to_string());
        }
        // The group is decided under the groups' lock: a new group is pushed to the router only when
        // the line is accepted, and before the list that names it is replaced.
        let mut groups = self.groups.lock().unwrap_or_else(|p| p.into_inner());
        let group = match &eff {
            e if *e == self.own => 0,
            e => groups.iter().position(|g| g == e).map_or(groups.len() + 1, |i| i + 1),
        };
        let is_new = group != 0 && group == groups.len() + 1;
        let row = LineInput {
            file: file.to_string(),
            number: 0,
            text: line.trim().to_string(),
            cert_name: parsed.file.clone(),
            filters: parsed.filters.clone(),
            client: eff.client,
            group,
        };
        let sites: Vec<&str> = self.client_sites.iter().map(String::as_str).collect();
        let number = self.all.crt_add(
            self.listener,
            row,
            |list| match list.client_conflict(&sites) {
                Some((_, site)) => Err(format!(
                    "the name of site '{site}', which has client certificates, cannot be taken by a line with other TLS options"
                )),
                None => Ok(()),
            },
            || {
                if is_new {
                    let cfg = build(&eff, &self.shared, group, &self.all, None, &self.inherit)?;
                    let id = self.router.push_group(cfg);
                    debug_assert_eq!(id, group);
                    groups.push(eff.clone());
                }
                Ok(())
            },
        )?;
        Ok(number)
    }

    fn del(&self, file: &str, spec: &str) -> Result<String, String> {
        self.all.crt_del(self.listener, file, spec)
    }

    fn sni(&self) -> Vec<SniRow> {
        self.all.crt_sni(self.listener)
    }
}
