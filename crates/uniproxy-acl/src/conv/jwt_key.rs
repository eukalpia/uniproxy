//! The public keys of `jwt_verify` and `jwt_verify_cert`: read from a PEM file when the
//! configuration is loaded, and kept in the form that `ring` takes.

use std::path::Path;

use x509_parser::asn1_rs::{FromDer, Oid};
use x509_parser::parse_x509_certificate;
use x509_parser::pem::Pem;
use x509_parser::public_key::{PublicKey as Parsed, RSAPublicKey};
use x509_parser::x509::SubjectPublicKeyInfo;

/// The largest file that is read.
const MAX_FILE: u64 = 1024 * 1024;

const P256: &str = "1.2.840.10045.3.1.7";
const P384: &str = "1.3.132.0.34";

#[derive(Debug, Clone)]
pub enum PublicKey {
    /// The PKCS#1 form.
    Rsa(Box<[u8]>),
    /// The point, not compressed.
    P256(Box<[u8]>),
    P384(Box<[u8]>),
}

impl PublicKey {
    pub fn kind(&self) -> &'static str {
        match self {
            PublicKey::Rsa(_) => "an RSA key",
            PublicKey::P256(_) => "a key on the curve P-256",
            PublicKey::P384(_) => "a key on the curve P-384",
        }
    }
}

/// The key in `path`: that of the first certificate or public key there. A file of HAProxy may
/// have the private key as well, which is skipped.
pub fn read(path: &Path) -> Result<PublicKey, String> {
    use std::io::Read as _;
    let shown = path.display();
    let unreadable = |e: std::io::Error| format!("cannot read '{shown}': {e}");
    let pre = std::fs::metadata(path).map_err(unreadable)?;
    if !pre.is_file() {
        return Err(format!("'{shown}' is not a regular file"));
    }
    let file = std::fs::File::open(path).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(format!("'{shown}' is not a regular file"));
    }
    let mut text = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut text).map_err(unreadable)?;
    if text.len() as u64 > MAX_FILE {
        return Err(format!("'{shown}' is too large for a key"));
    }
    for block in Pem::iter_from_buffer(&text) {
        let block = block.map_err(|_| format!("'{shown}' is not a PEM file"))?;
        let der = &block.contents;
        let key = match block.label.as_str() {
            "CERTIFICATE" => of_certificate(der),
            "PUBLIC KEY" => match SubjectPublicKeyInfo::from_der(der) {
                Ok((_, info)) => of_info(&info),
                Err(_) => Err("the public key cannot be read".into()),
            },
            "RSA PUBLIC KEY" => rsa(der),
            _ => continue,
        };
        return key.map_err(|e| format!("'{shown}': {e}"));
    }
    Err(format!("'{shown}' has neither a certificate nor a public key"))
}

/// The key of the certificate `der`.
pub fn of_certificate(der: &[u8]) -> Result<PublicKey, String> {
    match parse_x509_certificate(der) {
        Ok((_, cert)) => of_info(cert.public_key()),
        Err(_) => Err("the certificate cannot be read".into()),
    }
}

fn of_info(info: &SubjectPublicKeyInfo<'_>) -> Result<PublicKey, String> {
    match info.parsed() {
        Ok(Parsed::RSA(_)) => rsa(&info.subject_public_key.data),
        Ok(Parsed::EC(point)) => {
            let curve = info.algorithm.parameters.clone().and_then(|p| Oid::try_from(p).ok()).map(|o| o.to_id_string());
            let point = point.data();
            match (curve.as_deref(), point.first(), point.len()) {
                (Some(P256), Some(4), 65) => Ok(PublicKey::P256(point.into())),
                (Some(P384), Some(4), 97) => Ok(PublicKey::P384(point.into())),
                (Some(P256 | P384), ..) => Err("the point of the key is compressed".into()),
                _ => Err("the key is on a curve that is not available: P-256 and P-384 are".into()),
            }
        }
        _ => Err("the key is neither RSA nor ECDSA".into()),
    }
}

fn rsa(der: &[u8]) -> Result<PublicKey, String> {
    let (_, key) = RSAPublicKey::from_der(der).map_err(|_| "the RSA key cannot be read".to_owned())?;
    // What the signature check takes: with a shorter key every token would fail.
    match key.key_size() {
        2048..=8192 => Ok(PublicKey::Rsa(der.into())),
        bits => Err(format!("an RSA key of {bits} bits: from 2048 to 8192 are taken")),
    }
}
