//! External account binding (RFC 8555 section 7.3.4): the CA's credential for a new account.
//!
//! The CA gives a key id and a MAC key. The account's `newAccount` request carries an inner JWS,
//! MACed with that key, whose payload is the account's public JWK. The CA checks the MAC and then
//! ties the new account to the credential. Only account creation needs it.

use std::fmt;
use std::io;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use serde_json::{Value, json};

use crate::error::Error;
use crate::jws::{AccountKey, b64};

/// Longest key id we accept from a file: a CA's ids are short, and the file is not trusted.
const MAX_KEY_ID: usize = 256;
/// Longest MAC key we accept. Keys are 32 to 64 bytes in practice.
const MAX_MAC_KEY: usize = 256;

/// The MAC algorithm of the binding (`eab-mac-alg`). HS256 by default in HAProxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MacAlg {
    #[default]
    Hs256,
    Hs384,
    Hs512,
}

impl MacAlg {
    /// The `alg` name in the JWS header.
    pub fn name(self) -> &'static str {
        match self {
            MacAlg::Hs256 => "HS256",
            MacAlg::Hs384 => "HS384",
            MacAlg::Hs512 => "HS512",
        }
    }

    /// Output size of the MAC: the shortest key the algorithm accepts without weakening.
    fn output_len(self) -> usize {
        match self {
            MacAlg::Hs256 => 32,
            MacAlg::Hs384 => 48,
            MacAlg::Hs512 => 64,
        }
    }

    fn ring(self) -> hmac::Algorithm {
        match self {
            MacAlg::Hs256 => hmac::HMAC_SHA256,
            MacAlg::Hs384 => hmac::HMAC_SHA384,
            MacAlg::Hs512 => hmac::HMAC_SHA512,
        }
    }
}

/// The CA's credential: key id, MAC key and algorithm. The MAC key is secret; `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Eab {
    key_id: String,
    mac_key: Vec<u8>,
    alg: MacAlg,
}

impl fmt::Debug for Eab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Eab")
            .field("key_id", &self.key_id)
            .field("mac_key", &"<redacted>")
            .field("alg", &self.alg)
            .finish()
    }
}

/// The binding's credential as files, read when an account is created (HAProxy reads them the
/// same way). Once the account exists they are not needed: a missing or unreadable file then does
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EabFiles {
    /// The key id, plain ASCII in one line.
    pub key_id_file: PathBuf,
    /// The MAC key, base64url in one line.
    pub mac_key_file: PathBuf,
    /// The MAC algorithm.
    pub alg: MacAlg,
}

impl EabFiles {
    /// The binding, `None` if either file is empty (HAProxy ignores an empty file).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] naming the file, for one that cannot be read or a MAC key that is no good.
    /// The secret text is never in an error.
    pub(crate) fn load(&self) -> Result<Option<Eab>, Error> {
        let key_id = read_line(&self.key_id_file)?;
        let mac_key = read_line(&self.mac_key_file)?;
        if key_id.is_empty() || mac_key.is_empty() {
            return Ok(None);
        }
        Eab::from_base64url(&key_id, &mac_key, self.alg)
            .map(Some)
            .map_err(|e| Error::Config(format!("{}: {e}", self.mac_key_file.display())))
    }
}

/// Most bytes read from an EAB credential file.
const MAX_EAB_FILE: u64 = 4096;

/// The file's text without its final newline (and a `\r` before it). Nothing else is trimmed.
/// Bounded and opened as a regular file so a FIFO or oversized file cannot block or exhaust memory.
fn read_line(path: &std::path::Path) -> Result<String, Error> {
    let raw = uniproxy_rt::file::read_whole(path, MAX_EAB_FILE)
        .map_err(|e: io::Error| Error::Config(format!("{}: {e}", path.display())))?;
    let text = String::from_utf8(raw)
        .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    Ok(text.strip_suffix('\r').unwrap_or(text).to_string())
}

impl Eab {
    /// A credential from its parts. `mac_key` is the decoded key, not base64url.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for an empty or non-ASCII key id, an empty or oversized MAC key, or a
    /// MAC key shorter than the algorithm's output (RFC 7518 section 3.2 wants at least that).
    pub fn new(key_id: &str, mac_key: &[u8], alg: MacAlg) -> Result<Eab, Error> {
        if key_id.is_empty() || key_id.len() > MAX_KEY_ID || !key_id.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            return Err(Error::Config("EAB key id must be 1 to 256 printable ASCII characters".into()));
        }
        if mac_key.len() < alg.output_len() || mac_key.len() > MAX_MAC_KEY {
            return Err(Error::Config(format!(
                "EAB MAC key for {} must be {} to {MAX_MAC_KEY} bytes",
                alg.name(),
                alg.output_len()
            )));
        }
        Ok(Eab { key_id: key_id.to_string(), mac_key: mac_key.to_vec(), alg })
    }

    /// A credential whose MAC key is base64url text, as the CA gives it.
    pub fn from_base64url(key_id: &str, mac_key_b64: &str, alg: MacAlg) -> Result<Eab, Error> {
        let raw = URL_SAFE_NO_PAD
            .decode(mac_key_b64.trim_end_matches('='))
            .map_err(|_| Error::Config("EAB MAC key is not base64url".into()))?;
        Eab::new(key_id, &raw, alg)
    }

    /// The key id (`kid` of the inner JWS).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The MAC algorithm.
    pub fn alg(&self) -> MacAlg {
        self.alg
    }

    /// The `externalAccountBinding` member of a `newAccount` payload: a flattened JWS whose
    /// protected header names the key id and the `newAccount` URL, and whose payload is the
    /// account's JWK.
    pub(crate) fn binding(&self, account: &AccountKey, new_account_url: &str) -> Result<Value, Error> {
        let protected = json!({ "alg": self.alg.name(), "kid": self.key_id, "url": new_account_url });
        let protected_b64 = b64(&serde_json::to_vec(&protected).map_err(|e| Error::Protocol(format!("EAB header: {e}")))?);
        let payload_b64 = b64(&serde_json::to_vec(&account.jwk()).map_err(|e| Error::Protocol(format!("EAB payload: {e}")))?);
        let key = hmac::Key::new(self.alg.ring(), &self.mac_key);
        let tag = hmac::sign(&key, format!("{protected_b64}.{payload_b64}").as_bytes());
        Ok(json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": b64(tag.as_ref()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_key_must_be_long_enough_for_the_algorithm() {
        assert!(Eab::new("kid", &[7u8; 31], MacAlg::Hs256).is_err());
        assert!(Eab::new("kid", &[7u8; 32], MacAlg::Hs256).is_ok());
        assert!(Eab::new("kid", &[7u8; 47], MacAlg::Hs384).is_err());
        assert!(Eab::new("kid", &[7u8; 64], MacAlg::Hs512).is_ok());
        assert!(Eab::new("kid", &[7u8; 257], MacAlg::Hs256).is_err());
    }

    #[test]
    fn key_id_must_be_printable_ascii() {
        assert!(Eab::new("", &[7u8; 32], MacAlg::Hs256).is_err());
        assert!(Eab::new("has space", &[7u8; 32], MacAlg::Hs256).is_err());
        assert!(Eab::new("kid\n", &[7u8; 32], MacAlg::Hs256).is_err());
        assert!(Eab::new(&"k".repeat(257), &[7u8; 32], MacAlg::Hs256).is_err());
        assert!(Eab::new("kid-1_ok.2", &[7u8; 32], MacAlg::Hs256).is_ok());
    }

    #[test]
    fn base64url_mac_key_is_decoded_and_bad_text_refused() {
        let key = b64(&[9u8; 32]);
        let eab = Eab::from_base64url("kid", &key, MacAlg::Hs256).unwrap();
        assert_eq!(eab.key_id(), "kid");
        assert!(Eab::from_base64url("kid", "not base64!", MacAlg::Hs256).is_err());
    }

    #[test]
    fn debug_does_not_show_the_mac_key() {
        let eab = Eab::new("kid", &[0xabu8; 32], MacAlg::Hs256).unwrap();
        let shown = format!("{eab:?}");
        assert!(shown.contains("kid"));
        assert!(shown.contains("redacted"));
        assert!(!shown.contains("171"), "the key bytes must not show: {shown}");
    }

    #[test]
    fn files_are_read_for_one_account_creation_and_their_newline_is_dropped() {
        let dir = std::env::temp_dir().join(format!("uniproxy-eab-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let kid = dir.join("kid");
        let mac = dir.join("mac");
        std::fs::write(&kid, b"kid-7\n").unwrap();
        std::fs::write(&mac, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n").unwrap();
        let files = EabFiles { key_id_file: kid.clone(), mac_key_file: mac.clone(), alg: MacAlg::Hs256 };
        assert_eq!(files.load().unwrap().expect("binding").key_id(), "kid-7");
        std::fs::write(&kid, b"").unwrap();
        assert!(files.load().unwrap().is_none(), "an empty file means no binding");
        std::fs::remove_file(&kid).unwrap();
        let err = files.load().unwrap_err().to_string();
        assert!(err.contains("kid"), "{err}");
        let big = dir.join("big");
        std::fs::write(&big, vec![b'a'; 8192]).unwrap();
        assert!(read_line(&big).is_err(), "oversized EAB file must be rejected");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
