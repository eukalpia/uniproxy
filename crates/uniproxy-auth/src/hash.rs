//! Stored password hashes: validation at config time, verification at request time.
//!
//! Supported (verify only):
//! - `$6$` SHA-512-crypt and `$5$` SHA-256-crypt, with optional `rounds=N` (1000..=1000000);
//! - `$2a$`, `$2b$`, `$2y$` bcrypt, with cost 4..=14;
//! - `$1$` MD5-crypt, only with `allow_weak_hashes`.
//!
//! Refused: traditional DES crypt (13 characters, always), `$2x$`, yescrypt (`$y$`, no verified
//! pure-Rust MCF implementation), and anything else unknown.

use std::str::FromStr;

use md5::{Digest, Md5};
use sha_crypt::{PasswordVerifier, ShaCrypt};
use subtle::ConstantTimeEq;

use crate::cache::process_key;

pub(crate) const BCRYPT_MIN_COST: u32 = 4;
pub(crate) const BCRYPT_MAX_COST: u32 = 14;
pub(crate) const SHA_ROUNDS_DEFAULT: u32 = 5_000;
pub(crate) const SHA_ROUNDS_MIN: u32 = 1_000;
pub(crate) const SHA_ROUNDS_MAX: u32 = 1_000_000;
/// MD5-crypt has a fixed 1000 rounds and no cost parameter.
const MD5_ROUNDS: u32 = 1_000;

#[cfg(test)]
thread_local! {
    /// Counts calls to `StoredHash::verify` on this thread, for the timing-path tests.
    pub(crate) static VERIFY_CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Scheme {
    Sha512Crypt,
    Sha256Crypt,
    Bcrypt,
    Md5Crypt,
}

/// A validated hash string together with the parameters that set its per-login cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredHash {
    scheme: Scheme,
    /// bcrypt cost, sha-crypt rounds, or the fixed MD5-crypt round count.
    cost: u32,
    text: String,
}

impl StoredHash {
    /// Validates a `password` directive value. Errors are plain messages. The caller adds the
    /// user and line.
    pub(crate) fn parse(text: &str, allow_weak: bool) -> Result<Self, String> {
        if !text.is_ascii() {
            return Err("hash must be ASCII".into());
        }
        if text.starts_with("$6$") {
            return parse_sha(text, Scheme::Sha512Crypt, 86);
        }
        if text.starts_with("$5$") {
            return parse_sha(text, Scheme::Sha256Crypt, 43);
        }
        if matches!(text.get(..4), Some("$2a$" | "$2b$" | "$2y$")) {
            return parse_bcrypt(text);
        }
        if text.starts_with("$2") {
            return Err(
                "bcrypt variant $2x$ (and bare $2$) is refused: it is a known-buggy \
                        variant; re-hash with $2b$"
                    .into(),
            );
        }
        if text.starts_with("$1$") {
            if !allow_weak {
                return Err(
                    "MD5-crypt ($1$) is insecure and refused; re-hash with $6$ or \
                            bcrypt, or set allow_weak_hashes to import it"
                        .into(),
                );
            }
            return parse_md5(text);
        }
        if text.starts_with("$y$") {
            return Err(
                "yescrypt ($y$) is not supported: there is no verified pure-Rust MCF \
                        implementation; re-hash with $6$ or bcrypt"
                    .into(),
            );
        }
        if text.starts_with('$') {
            return Err(
                "unsupported hash format; supported: $6$, $5$, $2a$/$2b$/$2y$ \
                        (and $1$ with allow_weak_hashes)"
                    .into(),
            );
        }
        if text.len() == 13 && text.bytes().all(is_crypt_char) {
            return Err(
                "traditional DES crypt(3) is refused: 56-bit key, and not verifiable \
                        here; re-hash with $6$ or bcrypt"
                    .into(),
            );
        }
        Err("not a recognized password hash; use insecure-password for plaintext".into())
    }

    pub(crate) fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub(crate) fn cost(&self) -> u32 {
        self.cost
    }

    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Full verification, which costs what the configured hash costs.
    pub(crate) fn verify(&self, password: &[u8]) -> bool {
        #[cfg(test)]
        VERIFY_CALLS.with(|c| c.set(c.get() + 1));
        match self.scheme {
            Scheme::Sha512Crypt | Scheme::Sha256Crypt => ShaCrypt::default()
                .verify_password(password, self.text.as_str())
                .is_ok(),
            Scheme::Bcrypt => bcrypt::verify(password, &self.text).unwrap_or(false),
            Scheme::Md5Crypt => {
                let salt = md5_salt(&self.text);
                let computed = md5_crypt_string(password, salt);
                bool::from(computed.as_bytes().ct_eq(self.text.as_bytes()))
            }
        }
    }
}

/// Compares a candidate against a plaintext password in constant time. Both sides are hashed
/// with the process key first, so the comparison is always of 32-byte digests (no length leak).
pub(crate) fn plain_eq(candidate: &[u8], stored: &[u8]) -> bool {
    let key = process_key();
    let a = blake3::keyed_hash(key, candidate);
    let b = blake3::keyed_hash(key, stored);
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub(crate) fn is_md5_of(text: &[u8], digest: &[u8; 16]) -> bool {
    bool::from(Md5::digest(text).as_slice().ct_eq(digest))
}

fn is_crypt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'/'
}

fn parse_sha(text: &str, scheme: Scheme, digest_len: usize) -> Result<StoredHash, String> {
    let body = &text[3..];
    let (rounds, body) = match body.strip_prefix("rounds=") {
        Some(after) => {
            let (number, rest) = after
                .split_once('$')
                .ok_or("malformed rounds field in sha-crypt hash")?;
            if number.is_empty() || number.len() > 9 || !number.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("malformed rounds value in sha-crypt hash".into());
            }
            let rounds: u32 = number
                .parse()
                .map_err(|_| "malformed rounds value in sha-crypt hash".to_string())?;
            if rounds > SHA_ROUNDS_MAX {
                return Err(format!(
                    "sha-crypt rounds={rounds} exceeds the limit {SHA_ROUNDS_MAX}: every login \
                     pays this cost"
                ));
            }
            if rounds < SHA_ROUNDS_MIN {
                return Err(format!(
                    "sha-crypt rounds={rounds} is below the minimum {SHA_ROUNDS_MIN} (glibc would \
                     silently clamp it; refused instead)"
                ));
            }
            (rounds, rest)
        }
        None => (SHA_ROUNDS_DEFAULT, body),
    };
    let (salt, digest) = body
        .split_once('$')
        .ok_or("sha-crypt hash needs a salt and a digest")?;
    if salt.is_empty() || salt.len() > 16 || !salt.bytes().all(is_crypt_char) {
        return Err("malformed salt in sha-crypt hash (1 to 16 characters of ./0-9A-Za-z)".into());
    }
    if digest.len() != digest_len || !digest.bytes().all(is_crypt_char) {
        return Err(format!(
            "malformed digest in sha-crypt hash (expected {digest_len} characters)"
        ));
    }
    Ok(StoredHash {
        scheme,
        cost: rounds,
        text: text.to_string(),
    })
}

fn parse_bcrypt(text: &str) -> Result<StoredHash, String> {
    if text.len() != 60 {
        return Err("bcrypt hash must be exactly 60 characters".into());
    }
    if text.as_bytes()[6] != b'$' {
        return Err("malformed bcrypt hash".into());
    }
    let cost_digits = &text[4..6];
    if !cost_digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("malformed bcrypt cost".into());
    }
    let cost: u32 = cost_digits
        .parse()
        .map_err(|_| "malformed bcrypt cost".to_string())?;
    if cost > BCRYPT_MAX_COST {
        return Err(format!(
            "bcrypt cost {cost} exceeds the limit {BCRYPT_MAX_COST}: every login pays this cost"
        ));
    }
    if cost < BCRYPT_MIN_COST {
        return Err(format!(
            "bcrypt cost {cost} is below the minimum {BCRYPT_MIN_COST}"
        ));
    }
    let rest = &text[7..];
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
    {
        return Err("malformed bcrypt salt or digest".into());
    }
    // Let the bcrypt crate validate the whole string as well.
    bcrypt::HashParts::from_str(text).map_err(|e| format!("invalid bcrypt hash: {e}"))?;
    Ok(StoredHash {
        scheme: Scheme::Bcrypt,
        cost,
        text: text.to_string(),
    })
}

fn parse_md5(text: &str) -> Result<StoredHash, String> {
    let body = &text[3..];
    let (salt, digest) = body
        .split_once('$')
        .ok_or("MD5-crypt hash needs a salt and a digest")?;
    if salt.is_empty() || salt.len() > 8 || !salt.bytes().all(is_crypt_char) {
        return Err("malformed salt in MD5-crypt hash (1 to 8 characters)".into());
    }
    if digest.len() != 22 || !digest.bytes().all(is_crypt_char) {
        return Err("malformed digest in MD5-crypt hash (expected 22 characters)".into());
    }
    Ok(StoredHash {
        scheme: Scheme::Md5Crypt,
        cost: MD5_ROUNDS,
        text: text.to_string(),
    })
}

/// The salt field of a validated `$1$` string.
fn md5_salt(text: &str) -> &str {
    text[3..].split('$').next().unwrap_or("")
}

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// MD5-crypt as in FreeBSD and glibc (`$1$`), written from the published algorithm.
fn md5_crypt_string(password: &[u8], salt: &str) -> String {
    let fin = md5_crypt_digest(password, salt.as_bytes());
    let mut out = String::with_capacity(34);
    out.push_str("$1$");
    out.push_str(salt);
    out.push('$');
    for (a, b, c) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
        let v = (u32::from(fin[a]) << 16) | (u32::from(fin[b]) << 8) | u32::from(fin[c]);
        push_to64(&mut out, v, 4);
    }
    push_to64(&mut out, u32::from(fin[11]), 2);
    out
}

fn push_to64(out: &mut String, mut v: u32, n: usize) {
    for _ in 0..n {
        out.push(char::from(ITOA64[(v & 0x3f) as usize]));
        v >>= 6;
    }
}

fn md5_crypt_digest(password: &[u8], salt: &[u8]) -> [u8; 16] {
    let alt: [u8; 16] = {
        let mut h = Md5::new();
        h.update(password);
        h.update(salt);
        h.update(password);
        h.finalize().into()
    };
    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(b"$1$");
    ctx.update(salt);
    let mut remaining = password.len();
    while remaining > 0 {
        let n = remaining.min(16);
        ctx.update(&alt[..n]);
        remaining -= n;
    }
    // A NUL byte for odd lengths, otherwise the first password byte (NUL when empty).
    let first = password.first().copied().unwrap_or(0);
    let mut i = password.len();
    while i > 0 {
        ctx.update(if i & 1 == 1 { [0u8] } else { [first] });
        i >>= 1;
    }
    let mut fin: [u8; 16] = ctx.finalize().into();
    for round in 0..MD5_ROUNDS {
        let mut c = Md5::new();
        if round & 1 == 1 {
            c.update(password);
        } else {
            c.update(fin);
        }
        if round % 3 != 0 {
            c.update(salt);
        }
        if round % 7 != 0 {
            c.update(password);
        }
        if round & 1 == 1 {
            c.update(fin);
        } else {
            c.update(password);
        }
        fin = c.finalize().into();
    }
    fin
}
