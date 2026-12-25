//! The files with certificates and keys that the configuration names.

use std::path::{Path, PathBuf};

use std::sync::Arc;

use uniproxy_config::model::{CertRef, ClientAuth};
use uniproxy_tls::{ClientSetup, LiveConfig, Certs, ServedCerts, TlsParams};

/// Reads files. A relative path starts from the directory of the configuration.
#[derive(Clone, Copy)]
pub(crate) struct Files<'a>(&'a Path);

/// A certificate and its key: the name they are served under (the path), and both as PEM.
pub(super) struct Pair {
    pub(super) name: String,
    /// The file of the key when it is not the certificate's; named in the errors.
    pub(super) key_file: Option<String>,
    pub(super) cert: Vec<u8>,
    pub(super) key: Vec<u8>,
    /// The OCSP response in `<cert>.ocsp`, DER, when there is one (HAProxy's `ssl-load-extra-files
    /// ocsp`, which is on by default there).
    pub(super) ocsp: Option<Vec<u8>>,
}

/// What clients must show: the CA file and the revocation list, by the names the configuration
/// gives them. The process keeps them by name, so a commit of either reaches every listener.
pub(super) struct ClientPem {
    ca_name: String,
    ca: Vec<u8>,
    crl: Option<(String, Vec<u8>)>,
    required: bool,
    ca_names: bool,
}

impl ClientPem {
    /// The configuration of a listener that asks for these clients, registered so that a commit
    /// of the files replaces it.
    pub(super) fn live(&self, all: &ServedCerts, resolver: Arc<dyn Certs>, alpn: &[&[u8]], params: &TlsParams) -> Result<LiveConfig, uniproxy_tls::Error> {
        let crl = self.crl.as_ref().map(|(name, pem)| (name.as_str(), pem.as_slice()));
        let setup = ClientSetup {
            ca: (&self.ca_name, &self.ca),
            crl,
            required: self.required,
            ca_names: self.ca_names,
            alpn,
            params,
        };
        all.client_config(resolver, setup)
    }
}

impl<'a> Files<'a> {
    /// `dir`: that of the configuration, if it is in a file.
    pub(crate) fn of(dir: Option<&'a Path>) -> Files<'a> {
        Files(dir.unwrap_or(Path::new("")))
    }

    /// `what`: the setting that names the file, for the error.
    pub(super) fn read(&self, path: &Path, what: &str) -> Result<Vec<u8>, String> {
        std::fs::read(self.0.join(path)).map_err(|e| format!("{what}: {}: {e}", path.display()))
    }

    /// The certificate `cert` with its key: in `key`, or without that in the same file or in
    /// `<cert>.key`.
    pub(super) fn pair(&self, cert: &Path, key: Option<&Path>, what: &str) -> Result<Pair, String> {
        let name = cert.display().to_string();
        let ocsp = self.ocsp_beside(cert, what)?;
        let cert = self.read(cert, what)?;
        let key_file = key.map(|k| k.display().to_string());
        let key = match key {
            Some(key) => self.read(key, what)?,
            None if uniproxy_tls::pem_has_key(&cert) => cert.clone(),
            None => {
                let beside = PathBuf::from(format!("{name}.key"));
                self.read(&beside, what).map_err(|e| format!("{e} (и в {name} ключа нет)"))?
            }
        };
        Ok(Pair { name, key_file, cert, key, ocsp })
    }

    /// `<cert>.ocsp`, if it exists.
    fn ocsp_beside(&self, cert: &Path, what: &str) -> Result<Option<Vec<u8>>, String> {
        let beside = PathBuf::from(format!("{}.ocsp", cert.display()));
        if !self.0.join(&beside).is_file() {
            return Ok(None);
        }
        self.read(&beside, what).map(Some)
    }

    /// The certificates of `paths` in order: a file, or the files of a directory in name order.
    /// Those that HAProxy skips in a directory are skipped too: dot files, `.key`, `.issuer`,
    /// `.ocsp` and `.sctl`. A pair is a file with its key in another file.
    pub(super) fn set(&self, paths: &[CertRef], what: &str) -> Result<Vec<Pair>, String> {
        let mut out = Vec::new();
        for entry in paths {
            match entry {
                CertRef::Path(path) => {
                    for file in self.files(path, what)? {
                        out.push(self.pair(&file, None, what)?);
                    }
                }
                CertRef::Pair { cert, key } => out.push(self.pair(cert, Some(key), what)?),
            }
        }
        Ok(out)
    }

    /// The certificate `path`; of a directory the first one.
    pub(super) fn first(&self, path: &Path, what: &str) -> Result<Pair, String> {
        self.pair(&self.files(path, what)?[0], None, what)
    }

    /// One certificate of an entry: a file's, or the first of a directory.
    pub(super) fn one(&self, entry: &CertRef, what: &str) -> Result<Pair, String> {
        match entry {
            CertRef::Path(path) => self.first(path, what),
            CertRef::Pair { cert, key } => self.pair(cert, Some(key), what),
        }
    }

    /// `path` itself, or at least one file of the directory that it is.
    fn files(&self, path: &Path, what: &str) -> Result<Vec<PathBuf>, String> {
        let full = self.0.join(path);
        if !full.is_dir() {
            return Ok(vec![path.to_path_buf()]);
        }
        let failed = |e: std::io::Error| format!("{what}: {}: {e}", path.display());
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&full).map_err(failed)? {
            let name = entry.map_err(failed)?.file_name();
            let text = name.to_string_lossy();
            let skipped = text.starts_with('.') || [".key", ".issuer", ".ocsp", ".sctl"].iter().any(|s| text.ends_with(s));
            if !skipped && full.join(&name).is_file() {
                files.push(path.join(&name));
            }
        }
        if files.is_empty() {
            return Err(format!("{what}: {}: в каталоге нет сертификатов", path.display()));
        }
        files.sort();
        Ok(files)
    }

    pub(super) fn client_auth(&self, c: &ClientAuth, place: &str) -> Result<ClientPem, String> {
        let crl = match &c.crl {
            Some(p) => Some((p.display().to_string(), self.read(p, &format!("{place}: client_auth.crl"))?)),
            None => None,
        };
        let ca = self.read(&c.ca, &format!("{place}: client_auth.ca"))?;
        Ok(ClientPem { ca_name: c.ca.display().to_string(), ca, crl, required: c.required, ca_names: c.ca_names })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ocsp_file_beside_a_certificate_is_read_and_a_certificate_without_one_has_none() {
        let dir = std::env::temp_dir().join(format!("uniproxy-ocsp-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let pem = format!("{}{}", ck.cert.pem(), ck.signing_key.serialize_pem());
        std::fs::write(dir.join("a.pem"), &pem).unwrap();
        std::fs::write(dir.join("a.pem.ocsp"), [0x30, 0x03, 0x0a, 0x01, 0x02]).unwrap();
        std::fs::write(dir.join("b.pem"), &pem).unwrap();

        let files = Files::of(Some(&dir));
        let with = files.pair(Path::new("a.pem"), None, "tls.certs");
        let without = files.pair(Path::new("b.pem"), None, "tls.certs");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(with.unwrap().ocsp.as_deref(), Some(&[0x30, 0x03, 0x0a, 0x01, 0x02][..]));
        assert!(without.unwrap().ocsp.is_none());
    }
}
