//! Account state on disk: the ES256 account key (PKCS#8 PEM) and the account URL (JSON).
//!
//! Both files are `0600`. The key is the account's credential: anyone holding it can act as the
//! account. The JSON records which directory the account belongs to and the thumbprint of the
//! key it was created with, so a swapped key file is noticed instead of signing with a `kid`
//! that belongs to someone else.

use std::io::{self, Read};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject;
use serde_json::{Value, json};

use crate::error::Error;
use crate::jws::AccountKey;
use crate::storage::write_atomic;

/// File name of the account key inside the state directory.
pub(crate) const KEY_FILE: &str = "account.key.pem";
/// File name of the account metadata inside the state directory.
pub(crate) const META_FILE: &str = "account.json";
/// Most bytes read for an account key or metadata file.
const MAX_ACCOUNT_FILE: usize = 64 * 1024;

/// What `account.json` records about the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Meta {
    /// The directory URL the account was created in.
    pub(crate) directory: String,
    /// The account URL (the `kid`).
    pub(crate) url: String,
    /// The JWK thumbprint of the key the account was created with.
    pub(crate) thumbprint: String,
}

/// Loads the account key at `path` (PKCS#8 PEM), or `None` if there is no file. A key that
/// others can read is a note, not an error: the file may be a deliberate choice of the operator.
pub(crate) fn load_key_at(path: &Path) -> Result<Option<AccountKey>, Error> {
    let file = match uniproxy_rt::file::open_regular_read(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Storage(format!("reading {}", path.display()), e)),
    };
    #[cfg(unix)]
    if let Ok(meta) = file.metadata() {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            uniproxy_rt::note!("acme: the account key {} can be read by others; chmod 600 it", path.display());
        }
    }
    let mut pem = Vec::new();
    file.take(MAX_ACCOUNT_FILE as u64 + 1)
        .read_to_end(&mut pem)
        .map_err(|e| Error::Storage(format!("reading {}", path.display()), e))?;
    if pem.len() > MAX_ACCOUNT_FILE {
        return Err(Error::Storage(
            format!("reading {}", path.display()),
            io::Error::new(io::ErrorKind::FileTooLarge, format!("exceeds {MAX_ACCOUNT_FILE} bytes")),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(&pem)
        .map_err(|e| Error::Crypto(format!("{}: {e}", path.display())))?;
    match key {
        PrivateKeyDer::Pkcs8(der) => AccountKey::from_pkcs8(der.secret_pkcs8_der()).map(Some),
        _ => Err(Error::Crypto(format!("{} is not a PKCS#8 key", path.display()))),
    }
}

/// Stores the account key at `path` as PKCS#8 PEM, `0600`.
pub(crate) fn save_key_at(path: &Path, key: &AccountKey) -> Result<(), Error> {
    write_atomic(path, pkcs8_pem(key.pkcs8_der()).as_bytes(), 0o600)
}

/// Loads the account metadata, or `None` if there is none.
pub(crate) fn load_meta(dir: &Path) -> Result<Option<Meta>, Error> {
    let path = dir.join(META_FILE);
    let bytes = match uniproxy_rt::file::read_whole(&path, MAX_ACCOUNT_FILE as u64) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Storage(format!("reading {}", path.display()), e)),
    };
    let malformed = || Error::Config(format!("{} is malformed", path.display()));
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    let field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string).ok_or_else(malformed);
    Ok(Some(Meta {
        directory: field("directory")?,
        url: field("url")?,
        thumbprint: field("thumbprint")?,
    }))
}

/// Stores the account metadata, `0600`.
pub(crate) fn save_meta(dir: &Path, meta: &Meta) -> Result<(), Error> {
    let v = json!({ "directory": meta.directory, "url": meta.url, "thumbprint": meta.thumbprint });
    write_atomic(&dir.join(META_FILE), v.to_string().as_bytes(), 0o600)
}

/// PKCS#8 DER as a `PRIVATE KEY` PEM block, 64 columns.
fn pkcs8_pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN PRIVATE KEY-----\n");
    for line in b64.as_bytes().chunks(64) {
        // base64 output is ASCII, so this never fails.
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("uniproxy-acme-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn key_round_trips_through_pem_with_private_permissions() {
        let dir = tmp_dir("key");
        assert!(load_key_at(&dir.join(KEY_FILE)).unwrap().is_none());
        let key = AccountKey::generate().unwrap();
        save_key_at(&dir.join(KEY_FILE), &key).unwrap();
        let loaded = load_key_at(&dir.join(KEY_FILE)).unwrap().expect("saved key");
        assert_eq!(loaded.thumbprint(), key.thumbprint());
        #[cfg(unix)]
        assert_eq!(mode(&dir.join(KEY_FILE)), 0o600);
        let pem = fs::read_to_string(dir.join(KEY_FILE)).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(pem.lines().filter(|l| !l.starts_with("-----")).all(|l| l.len() <= 64));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn meta_round_trips_with_private_permissions() {
        let dir = tmp_dir("meta");
        assert!(load_meta(&dir).unwrap().is_none());
        let meta = Meta {
            directory: "https://ca.test/dir".into(),
            url: "https://ca.test/acct/1".into(),
            thumbprint: "abc-_".into(),
        };
        save_meta(&dir, &meta).unwrap();
        assert_eq!(load_meta(&dir).unwrap(), Some(meta));
        #[cfg(unix)]
        assert_eq!(mode(&dir.join(META_FILE)), 0o600);
        fs::write(dir.join(META_FILE), b"{\"url\": 3}").unwrap();
        assert!(matches!(load_meta(&dir), Err(Error::Config(_))));
        let padded = format!(
            "{{\"directory\":\"https://ca.test/dir\",\"url\":\"https://ca.test/acct/1\",\"thumbprint\":\"abc\",\"pad\":\"{}\"}}",
            "x".repeat(70 * 1024)
        );
        fs::write(dir.join(META_FILE), padded).unwrap();
        assert!(load_meta(&dir).is_err(), "oversized account metadata must be rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_key_is_an_error_not_a_new_key() {
        let dir = tmp_dir("corrupt");
        fs::write(dir.join(KEY_FILE), b"garbage").unwrap();
        assert!(matches!(load_key_at(&dir.join(KEY_FILE)), Err(Error::Crypto(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_readable_by_others_is_still_loaded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_dir("readable");
        let path = dir.join("account.pem");
        let key = AccountKey::generate().unwrap();
        save_key_at(&path, &key).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let loaded = load_key_at(&path).unwrap().expect("loaded, with a note");
        assert_eq!(loaded.thumbprint(), key.thumbprint());
        assert_eq!(mode(&path), 0o644, "the file is left as the operator has it");
        let _ = fs::remove_dir_all(&dir);
    }
}
