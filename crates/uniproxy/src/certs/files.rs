//! The files with certificates and keys that the configuration names.

use std::path::{Path, PathBuf};

use std::sync::Arc;

use uniproxy_config::model::{CertOptions, CertRef, ClientAuth, GlobalTls};
use uniproxy_tls::{ClientSetup, Issuers, LiveConfig, Certs, ServedCerts, TlsParams};

/// Reads files. A relative path starts from the directory of the configuration.
#[derive(Clone, Copy)]
pub(crate) struct Files<'a> {
    dir: &'a Path,
    /// The key of `foo.crt` is `foo.key`, and not `foo.crt.key`.
    key_del_ext: bool,
    /// `tls.cert_options`.
    options: &'a [CertOptions],
    /// `tls.issuers`.
    issuers: Option<&'a Issuers>,
}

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
    /// The PEM of the issuer, from `cert_options`.
    pub(super) issuer: Option<Vec<u8>>,
    pub(super) ocsp_update: bool,
}

/// What clients must show: the CA file and the revocation list, by the names the configuration
/// gives them. The process keeps them by name, so a commit of either reaches every listener.
pub(super) struct ClientPem {
    ca_name: String,
    ca: Vec<u8>,
    crl: Option<(String, Vec<u8>)>,
    required: bool,
    ignored: uniproxy_tls::Ignored,
    ca_names: bool,
    /// `ca_verify`: trusted for chains only (see `ClientAuthPem::verify_pem`).
    verify: Option<Vec<u8>>,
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
            ignored: self.ignored,
            ca_names: self.ca_names,
            verify: self.verify.as_deref(),
            alpn,
            params,
        };
        all.client_config(resolver, setup)
    }
}

impl<'a> Files<'a> {
    /// `dir`: that of the configuration, if it is in a file.
    pub(crate) fn of(dir: Option<&'a Path>) -> Files<'a> {
        Files { dir: dir.unwrap_or(Path::new("")), key_del_ext: false, options: &[], issuers: None }
    }

    /// As the `tls` block of the configuration says. `issuers`: see [`Files::issuers`].
    pub(crate) fn of_config(dir: Option<&'a Path>, tls: &'a GlobalTls, issuers: &'a Issuers) -> Files<'a> {
        Files { key_del_ext: tls.key_del_ext, options: &tls.cert_options, issuers: Some(issuers), ..Files::of(dir) }
    }

    /// The chains in the directory `tls.issuers`.
    pub(crate) fn issuers(dir: Option<&Path>, tls: &GlobalTls) -> Result<Issuers, String> {
        let mut out = Issuers::default();
        let Some(path) = &tls.issuers else { return Ok(out) };
        let (files, what) = (Files::of(dir), "tls.issuers");
        for file in files.files(path, what)? {
            out.add_pem(&files.read(&file, what)?).map_err(|e| format!("{what}: {}: {e}", file.display()))?;
        }
        Ok(out)
    }

    /// A path of the configuration as the process uses it: a relative one starts from the directory
    /// of the configuration, as every file does.
    pub(super) fn path(&self, path: &Path) -> PathBuf {
        self.dir.join(path)
    }

    /// `what`: the setting that names the file, for the error.
    pub(super) fn read(&self, path: &Path, what: &str) -> Result<Vec<u8>, String> {
        const MAX_CERT_FILE: u64 = 64 << 20;
        uniproxy_io::file::read_whole(&self.dir.join(path), MAX_CERT_FILE)
            .map_err(|e| format!("{what}: {}: {e}", path.display()))
    }

    /// The certificate `cert` with its key: in `key`, or without that in the same file or in
    /// `<cert>.key`.
    pub(super) fn pair(&self, cert: &Path, key: Option<&Path>, what: &str) -> Result<Pair, String> {
        let name = cert.display().to_string();
        let options = self.options.iter().find(|o| o.cert == cert);
        let ocsp = match options.and_then(|o| o.ocsp.as_deref()) {
            Some(path) => Some(self.read(path, what)?),
            None => self.ocsp_beside(cert, what)?,
        };
        let issuer = options.and_then(|o| o.issuer.as_deref()).map(|path| self.read(path, what)).transpose()?;
        let ocsp_update = options.is_some_and(|o| o.ocsp_update);
        // A bundle member keeps its suffix (HAProxy: del-ext "won't try to remove them").
        let bundle_member = matches!(cert.extension().and_then(|e| e.to_str()), Some("rsa" | "ecdsa" | "dsa"));
        let beside = if self.key_del_ext && !bundle_member { cert.with_extension("key") } else { PathBuf::from(format!("{name}.key")) };
        let mut cert = self.read(cert, what)?;
        let key_file = key.map(|k| k.display().to_string());
        let key = match key {
            Some(key) => self.read(key, what)?,
            None if uniproxy_tls::pem_has_key(&cert) => cert.clone(),
            None => {
                self.read(&beside, what).map_err(|e| format!("{e} (и в {name} ключа нет)"))?
            }
        };
        if let Some(issuers) = self.issuers {
            issuers.complete(&mut cert);
        }
        Ok(Pair { name, key_file, cert, key, ocsp, issuer, ocsp_update })
    }

    /// `<cert>.ocsp`, if it exists.
    fn ocsp_beside(&self, cert: &Path, what: &str) -> Result<Option<Vec<u8>>, String> {
        let beside = PathBuf::from(format!("{}.ocsp", cert.display()));
        if !self.dir.join(&beside).is_file() {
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
        let full = self.dir.join(path);
        if !full.is_dir() {
            // A missing file is a bundle when `<file>.dsa`, `.ecdsa` or `.rsa` exists (HAProxy
            // `ssl-load-extra-files bundle`, looked up in that order): each one is a certificate.
            if !full.exists() {
                let bundle: Vec<PathBuf> = ["dsa", "ecdsa", "rsa"]
                    .iter()
                    .map(|ext| PathBuf::from(format!("{}.{ext}", path.display())))
                    .filter(|p| self.dir.join(p).is_file())
                    .collect();
                if !bundle.is_empty() {
                    return Ok(bundle);
                }
            }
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
        let (ca, mut crl_dir) = self.ca_source(&c.ca, &format!("{place}: client_auth.ca"))?;
        let crl = match &c.crl {
            Some(p) => {
                let mut pem = self.read(p, &format!("{place}: client_auth.crl"))?;
                pem.append(&mut crl_dir);
                Some((p.display().to_string(), pem))
            }
            None if !crl_dir.is_empty() => Some((c.ca.display().to_string(), crl_dir)),
            None => None,
        };
        let verify = match &c.ca_verify {
            Some(p) => Some(self.read(p, &format!("{place}: client_auth.ca_verify"))?),
            None => None,
        };
        Ok(ClientPem { ca_name: c.ca.display().to_string(), ca, crl, required: c.required, ignored: c.ignored, ca_names: c.ca_names, verify })
    }

    /// The CA certificates of a `ca-file`: the PEM file, or every `.pem`, `.crt`, `.cer` (and
    /// `.crl`, returned apart) of a directory, in name order, dot files skipped, as HAProxy
    /// reads them. Returns the certificates and the revocation lists found in the directory.
    fn ca_source(&self, path: &Path, what: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
        if path.as_os_str() == "@system-ca" {
            return Ok((uniproxy_tls::system_ca_pem().map_err(|e| format!("{what}: {e}"))?, Vec::new()));
        }
        if !self.dir.join(path).is_dir() {
            return Ok((self.read(path, what)?, Vec::new()));
        }
        let failed = |e: std::io::Error| format!("{what}: {}: {e}", path.display());
        let mut names: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(self.dir.join(path)).map_err(failed)? {
            let name = entry.map_err(failed)?.file_name().to_string_lossy().into_owned();
            let ext = Path::new(&name).extension().and_then(|e| e.to_str()).unwrap_or("");
            if !name.starts_with('.') && ["pem", "crt", "cer", "crl"].contains(&ext) {
                names.push(name);
            }
        }
        names.sort();
        let (mut certs, mut crls) = (Vec::new(), Vec::new());
        for name in names {
            let bytes = self.read(&path.join(&name), what)?;
            if name.ends_with(".crl") { crls.extend(bytes) } else { certs.extend(bytes) }
        }
        if certs.is_empty() {
            return Err(format!("{what}: {}: в каталоге нет CA-сертификатов", path.display()));
        }
        Ok((certs, crls))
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

    #[test]
    fn the_options_of_a_certificate_name_its_response_and_issuer_files() {
        let dir = std::env::temp_dir().join(format!("uniproxy-cert-options-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        std::fs::write(dir.join("a.pem"), format!("{}{}", ck.cert.pem(), ck.signing_key.serialize_pem())).unwrap();
        std::fs::write(dir.join("a.pem.ocsp"), b"beside").unwrap();
        std::fs::write(dir.join("named.der"), b"named").unwrap();
        std::fs::write(dir.join("ca.pem"), b"issuer").unwrap();
        let mut tls = GlobalTls { cert_options: vec![CertOptions { cert: "a.pem".into(), ocsp: Some("named.der".into()), issuer: Some("ca.pem".into()), ocsp_update: true }], ..GlobalTls::default() };
        let nobody = Issuers::default();
        let pair = Files::of_config(Some(&dir), &tls, &nobody).pair(Path::new("a.pem"), None, "tls.certs").unwrap();
        assert_eq!((pair.ocsp.as_deref(), pair.issuer.as_deref(), pair.ocsp_update), (Some(&b"named"[..]), Some(&b"issuer"[..]), true));
        tls.cert_options[0].ocsp = Some("missing.der".into());
        let missing = Files::of_config(Some(&dir), &tls, &nobody).pair(Path::new("a.pem"), None, "tls.certs");
        std::fs::remove_dir_all(&dir).ok();
        assert!(missing.is_err_and(|e| e.contains("missing.der")), "a file that is named must be there");
    }

    #[test]
    fn a_ca_directory_gives_every_pem_certificate_in_name_order_and_skips_dot_files() {
        let dir = std::env::temp_dir().join(format!("uniproxy-ca-dir-{}", std::process::id()));
        let cas = dir.join("cas");
        std::fs::create_dir_all(&cas).unwrap();
        let one = rcgen::generate_simple_self_signed(vec!["one.test".to_string()]).unwrap();
        let two = rcgen::generate_simple_self_signed(vec!["two.test".to_string()]).unwrap();
        std::fs::write(cas.join("b.crt"), two.cert.pem()).unwrap();
        std::fs::write(cas.join("a.pem"), one.cert.pem()).unwrap();
        std::fs::write(cas.join(".hidden.pem"), one.cert.pem()).unwrap();
        std::fs::write(cas.join("notes.txt"), "not a certificate").unwrap();
        let auth = ClientAuth { ca: PathBuf::from("cas"), required: true, crl: None, ca_names: true, ca_verify: None, ignored: Default::default() };
        let got = Files::of(Some(&dir)).client_auth(&auth, "bind");
        std::fs::remove_dir_all(&dir).ok();
        let got = got.unwrap();
        let text = String::from_utf8(got.ca).unwrap();
        assert_eq!(text.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(text.find(&one.cert.pem()).unwrap() < text.find(&two.cert.pem()).unwrap());
    }

    #[test]
    fn key_del_ext_looks_for_the_key_with_the_certificate_extension_removed() {
        let dir = std::env::temp_dir().join(format!("uniproxy-del-ext-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["c.test".to_string()]).unwrap();
        std::fs::write(dir.join("c.crt"), ck.cert.pem()).unwrap();
        std::fs::write(dir.join("c.key"), ck.signing_key.serialize_pem()).unwrap();
        let with = Files::of_config(Some(&dir), &GlobalTls { key_del_ext: true, ..GlobalTls::default() }, &Issuers::default()).pair(Path::new("c.crt"), None, "tls.certs");
        let without = Files::of(Some(&dir)).pair(Path::new("c.crt"), None, "tls.certs");
        std::fs::remove_dir_all(&dir).ok();
        assert!(with.is_ok(), "the key is c.key");
        assert!(without.is_err(), "without the flag the key is c.crt.key");
    }

    #[test]
    fn a_missing_file_is_the_bundle_of_its_key_types_in_haproxy_order() {
        let dir = std::env::temp_dir().join(format!("uniproxy-bundle-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["b.test".to_string()]).unwrap();
        let pem = format!("{}{}", ck.cert.pem(), ck.signing_key.serialize_pem());
        std::fs::write(dir.join("site.pem.rsa"), &pem).unwrap();
        std::fs::write(dir.join("site.pem.ecdsa"), &pem).unwrap();
        let files = Files::of(Some(&dir));
        let set = files.set(&[CertRef::Path(PathBuf::from("site.pem"))], "tls.certs");
        let names: Vec<String> = set.map(|v| v.iter().map(|p| p.name.clone()).collect()).unwrap_or_default();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(names, vec!["site.pem.ecdsa".to_string(), "site.pem.rsa".to_string()]);
    }
}
