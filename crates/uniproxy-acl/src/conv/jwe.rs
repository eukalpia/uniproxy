//! `jwt_decrypt_secret` and `jwt_decrypt_jwk` (configuration.txt 7.3.1): the content of a JWE in
//! compact serialization, with a symmetric key. The algorithms are `dir`, the AES key wraps (A*KW),
//! the AES-GCM key wraps (A*GCMKW), and the content encryptions A*GCM and A*CBC-HS*. RSA and ECDH
//! are not here: `ring` cannot decrypt RSA, and ECDH-ES is not written by hand. A192GCM is refused
//! for the same reason: `ring` has no AES-192-GCM.
//!
//! A token that does not verify gives no value, as HAProxy's empty string does.

use std::borrow::Cow;
use std::sync::OnceLock;

use aes_kw::{KwAes128, KwAes192, KwAes256};
use aes_kw::cipher::KeyInit;
use ring::{aead, hmac};

use super::aes_cbc;
use super::crypto::{Operand, operand, operand_bytes};
use super::jwt::canonical;
use super::{Data, PrepEnv, Prepared, Scratch, arg_literal, bytes_of, is_var_name};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// A token longer than this is refused before anything is decoded.
const MAX_TOKEN: usize = 64 * 1024;

/// Where the key comes from: a base64 secret (`jwt_decrypt_secret`), or an `oct` JWK.
#[derive(Debug, Clone)]
pub enum Source {
    Secret(Operand),
    Jwk(Text),
}

/// The text of a JWK: written in the configuration, or read raw from a variable.
#[derive(Debug, Clone)]
pub enum Text {
    Lit(Vec<u8>),
    Var(String),
}

#[derive(Debug, Clone)]
pub struct Spec {
    source: Source,
}

pub fn prep_secret(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    Ok(Data::Jwe(Box::new(Spec { source: Source::Secret(operand(args, 0, "secret")?) })))
}

pub fn prep_jwk(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let text = arg_literal(args, 0).unwrap_or_default();
    let text = if is_var_name(&text) { Text::Var(text) } else { Text::Lit(text.into_bytes()) };
    Ok(Data::Jwe(Box::new(Spec { source: Source::Jwk(text) })))
}

/// The key bytes of the converter at evaluation time.
fn key_of(source: &Source, ctx: &dyn Ctx) -> Option<Vec<u8>> {
    match source {
        Source::Secret(op) => operand_bytes(op, ctx),
        Source::Jwk(text) => {
            let text = match text {
                Text::Lit(v) => Cow::Borrowed(v.as_slice()),
                Text::Var(name) => bytes_of(ctx.var(name)?)?,
            };
            let serde_json::Value::Object(fields) = serde_json::from_slice(&text).ok()? else { return None };
            if fields.get("kty")?.as_str()? != "oct" {
                return None;
            }
            canonical(fields.get("k")?.as_str()?.as_bytes())
        }
    }
}

/// How the content key is got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    /// `dir`: the key is the content key.
    Direct,
    /// `A*KW`: the key wraps the content key, with a key of this many bytes.
    Wrap(usize),
    /// `A*GCMKW`: AES-GCM with a key of this many bytes, with the IV and tag of the header.
    GcmWrap(usize),
}

/// How the content is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    /// A128GCM, A256GCM: the content key has this many bytes.
    Gcm(usize),
    /// A*CBC-HS*: the content key has `2 * half` bytes; the tag has `tag` bytes.
    CbcHmac { half: usize, bits: u16, hash: &'static hmac::Algorithm, tag: usize },
}

/// The names of the key algorithms and of the encryptions that are managed (RFC 7518 4.1, 5.1).
pub const ALGORITHMS: [&str; 6] = ["dir", "A128KW", "A192KW", "A256KW", "A128GCMKW", "A256GCMKW"];
pub const ENCRYPTIONS: [&str; 5] = ["A128GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"];

/// What of them may be used: `None` is all of them.
#[derive(Debug, Clone, Default)]
struct Allowed {
    algorithms: Option<Vec<String>>,
    encryptions: Option<Vec<String>>,
}

impl Allowed {
    fn of(algorithms: Option<&[String]>, encryptions: Option<&[String]>) -> Result<Allowed, String> {
        for (names, known) in [(algorithms, &ALGORITHMS[..]), (encryptions, &ENCRYPTIONS[..])] {
            if let Some(name) = names.into_iter().flatten().find(|n| !known.contains(&n.as_str())) {
                return Err(format!("нет такого алгоритма \"{name}\", есть {}", known.join(", ")));
            }
        }
        Ok(Allowed { algorithms: algorithms.map(<[String]>::to_vec), encryptions: encryptions.map(<[String]>::to_vec) })
    }

    fn both(&self, alg: &str, enc: &str) -> bool {
        let has = |names: &Option<Vec<String>>, name: &str| names.as_ref().is_none_or(|n| n.iter().any(|n| n == name));
        has(&self.algorithms, alg) && has(&self.encryptions, enc)
    }
}

static ALLOWED: OnceLock<Allowed> = OnceLock::new();

/// Tokens with other algorithms than these are not decrypted by this process (`jwt.decrypt_alg_list`,
/// `jwt.decrypt_enc_list`). `None`: all that are managed. A name that is not among them is an error.
/// The first call counts.
pub fn allow_only(algorithms: Option<&[String]>, encryptions: Option<&[String]>) -> Result<(), String> {
    let allowed = Allowed::of(algorithms, encryptions)?;
    if algorithms.is_some() || encryptions.is_some() {
        let _ = ALLOWED.set(allowed);
    }
    Ok(())
}

fn key_of_alg(alg: &str) -> Option<Key> {
    Some(match alg {
        "dir" => Key::Direct,
        "A128KW" => Key::Wrap(16),
        "A192KW" => Key::Wrap(24),
        "A256KW" => Key::Wrap(32),
        "A128GCMKW" => Key::GcmWrap(16),
        "A256GCMKW" => Key::GcmWrap(32),
        _ => return None,
    })
}

fn content_of_enc(enc: &str) -> Option<Content> {
    Some(match enc {
        "A128GCM" => Content::Gcm(16),
        "A256GCM" => Content::Gcm(32),
        "A128CBC-HS256" => Content::CbcHmac { half: 16, bits: 128, hash: &hmac::HMAC_SHA256, tag: 16 },
        "A192CBC-HS384" => Content::CbcHmac { half: 24, bits: 192, hash: &hmac::HMAC_SHA384, tag: 24 },
        "A256CBC-HS512" => Content::CbcHmac { half: 32, bits: 256, hash: &hmac::HMAC_SHA512, tag: 32 },
        _ => return None,
    })
}

/// The header fields that matter here, read from the decoded JOSE header.
struct Header {
    key: Key,
    content: Content,
    iv: Option<Vec<u8>>,
    tag: Option<Vec<u8>>,
}

fn header_of(bytes: &[u8]) -> Option<Header> {
    let serde_json::Value::Object(fields) = serde_json::from_slice(bytes).ok()? else { return None };
    // A critical header needs extensions that this does not know.
    if fields.contains_key("crit") {
        return None;
    }
    let (alg, enc) = (fields.get("alg")?.as_str()?, fields.get("enc")?.as_str()?);
    if ALLOWED.get().is_some_and(|allowed| !allowed.both(alg, enc)) {
        return None;
    }
    let (key, content) = (key_of_alg(alg)?, content_of_enc(enc)?);
    let part = |name: &str| -> Option<Vec<u8>> { canonical(fields.get(name)?.as_str()?.as_bytes()) };
    let (iv, tag) = match key {
        Key::GcmWrap(_) => (Some(part("iv")?), Some(part("tag")?)),
        _ => (None, None),
    };
    Some(Header { key, content, iv, tag })
}

/// Decrypts a compact JWE with `key`. `None` when the token is not one, its algorithms are not
/// managed, or the tag does not verify.
pub fn open(token: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if token.len() > MAX_TOKEN || token.contains(&b'=') {
        return None;
    }
    let mut dots = token.iter().enumerate().filter(|(_, c)| **c == b'.').map(|(i, _)| i);
    let (a, b, c, d) = (dots.next()?, dots.next()?, dots.next()?, dots.next()?);
    if dots.next().is_some() {
        return None;
    }
    let (head_seg, cek_seg, iv_seg, ct_seg, tag_seg) = (&token[..a], &token[a + 1..b], &token[b + 1..c], &token[c + 1..d], &token[d + 1..]);
    let head_bytes = canonical(head_seg)?;
    let header = header_of(&head_bytes)?;
    let encrypted_key = canonical(cek_seg)?;
    let iv = canonical(iv_seg)?;
    let ciphertext = canonical(ct_seg)?;
    let tag = canonical(tag_seg)?;
    let cek = content_key(&header, &encrypted_key, key)?;
    decrypt_content(&header, &cek, head_seg, &iv, &ciphertext, &tag)
}

/// The content key: the key itself for `dir`, else what the key unwraps or opens.
fn content_key(header: &Header, encrypted_key: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let want = match header.content {
        Content::Gcm(n) => n,
        Content::CbcHmac { half, .. } => 2 * half,
    };
    let cek = match header.key {
        Key::Direct => {
            if !encrypted_key.is_empty() {
                return None;
            }
            key.get(..want)?.to_vec()
        }
        Key::Wrap(n) => {
            let kek = key.get(..n)?;
            let mut buf = vec![0u8; encrypted_key.len()];
            let out = match n {
                16 => KwAes128::new_from_slice(kek).ok()?.unwrap_key(encrypted_key, &mut buf).ok()?,
                24 => KwAes192::new_from_slice(kek).ok()?.unwrap_key(encrypted_key, &mut buf).ok()?,
                _ => KwAes256::new_from_slice(kek).ok()?.unwrap_key(encrypted_key, &mut buf).ok()?,
            };
            out.to_vec()
        }
        Key::GcmWrap(n) => {
            let kek = key.get(..n)?;
            let alg = if n == 16 { &aead::AES_128_GCM } else { &aead::AES_256_GCM };
            let nonce = aead::Nonce::try_assume_unique_for_key(header.iv.as_deref()?).ok()?;
            let mut buf = encrypted_key.to_vec();
            buf.extend_from_slice(header.tag.as_deref()?);
            let key = aead::LessSafeKey::new(aead::UnboundKey::new(alg, kek).ok()?);
            key.open_in_place(nonce, aead::Aad::empty(), &mut buf).ok()?.to_vec()
        }
    };
    (cek.len() == want).then_some(cek)
}

/// Checks the tag of a CBC-HS token before anything is decrypted, then decrypts with AES-CBC.
fn decrypt_content(header: &Header, cek: &[u8], head_seg: &[u8], iv: &[u8], ciphertext: &[u8], tag: &[u8]) -> Option<Vec<u8>> {
    match header.content {
        Content::Gcm(n) => {
            let alg = if n == 16 { &aead::AES_128_GCM } else { &aead::AES_256_GCM };
            let nonce = aead::Nonce::try_assume_unique_for_key(iv).ok()?;
            let mut buf = ciphertext.to_vec();
            buf.extend_from_slice(tag);
            let key = aead::LessSafeKey::new(aead::UnboundKey::new(alg, cek).ok()?);
            key.open_in_place(nonce, aead::Aad::from(head_seg), &mut buf).ok()?;
            buf.truncate(ciphertext.len());
            Some(buf)
        }
        Content::CbcHmac { half, bits, hash, tag: tag_len } => {
            if iv.len() != 16 || tag.len() != tag_len {
                return None;
            }
            let (mac_key, enc_key) = cek.split_at(half);
            let mut signed = Vec::with_capacity(head_seg.len() + iv.len() + ciphertext.len() + 8);
            signed.extend_from_slice(head_seg);
            signed.extend_from_slice(iv);
            signed.extend_from_slice(ciphertext);
            signed.extend_from_slice(&((head_seg.len() as u64) * 8).to_be_bytes());
            let expected = hmac::sign(&hmac::Key::new(*hash, mac_key), &signed);
            // No early exit: the time does not tell how many bytes of the tag were right.
            let differ = expected.as_ref()[..tag_len].iter().zip(tag).fold(0u8, |acc, (a, b)| acc | (a ^ b));
            if differ != 0 {
                return None;
            }
            aes_cbc::run(bits, enc_key, iv, ciphertext, true)
        }
    }
}

/// `jwt_decrypt_secret` and `jwt_decrypt_jwk`: the decrypted content, raw.
pub fn c_jwe<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Jwe(spec) = &p.data else { return None };
    let token = bytes_of(s)?;
    let key = key_of(&spec.source, ctx)?;
    open(&token, &key).map(|plain| Sample::Bin(Cow::Owned(plain)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lists_know_every_algorithm_that_is_managed() {
        assert!(ALGORITHMS.iter().all(|a| key_of_alg(a).is_some()) && ENCRYPTIONS.iter().all(|e| content_of_enc(e).is_some()));
    }

    #[test]
    fn only_what_is_allowed_is_decrypted() {
        let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let (algs, encs) = (names(&["A128KW", "dir"]), names(&["A256GCM"]));
        let both = Allowed::of(Some(&algs), Some(&encs)).unwrap();
        assert!(both.both("dir", "A256GCM"));
        assert!(!both.both("A256KW", "A256GCM") && !both.both("dir", "A128GCM"));
        let one = Allowed::of(None, Some(&encs)).unwrap();
        assert!(one.both("A256KW", "A256GCM") && !one.both("dir", "A128GCM"));
        assert!(Allowed::of(Some(&names(&["RSA1_5"])), None).unwrap_err().contains("RSA1_5"));
        // An empty list is no list of all: nothing is decrypted.
        assert!(!Allowed::of(Some(&[]), None).unwrap().both("dir", "A256GCM"));
    }
}
