//! AEAD decryption for `aes_gcm_dec` (configuration.txt 7.3.1). The cipher is `ring`'s AES-GCM,
//! which only takes 96-bit nonces and 128- or 256-bit keys (no AES-192 in `ring`). The
//! encrypting converter `aes_gcm_enc` stores the tag in a variable, which the evaluation context
//! cannot take, so it is not provided. The CBC converters need raw AES blocks, which `ring` does
//! not expose, so they are not provided either.

use std::borrow::Cow;

use ring::{aead, hmac};

use super::encode::{b64_std_decode, b64_url_decode};
use super::{Data, Prepared, PrepEnv, Scratch, arg_literal, bytes_of, is_var_name};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// A base64 argument: decoded when configured if it is a literal, read and decoded per sample
/// when it names a variable.
#[derive(Debug, Clone)]
pub enum Operand {
    Lit(Vec<u8>),
    Var(String),
}

/// The configured parameters of `aes_gcm_dec(bits, nonce, key, tag[, aad])`.
#[derive(Debug, Clone)]
pub struct AeadSpec {
    bits: u16,
    nonce: Operand,
    key: Operand,
    tag: Operand,
    aad: Option<Operand>,
}

fn operand(args: &[Arg], idx: usize, what: &str) -> Result<Operand, String> {
    match args.get(idx) {
        None => Err(format!("missing {what}")),
        Some(Arg::Str(name)) if is_var_name(name) => Ok(Operand::Var(name.clone())),
        Some(_) => {
            let text = arg_literal(args, idx).unwrap_or_default();
            b64_std_decode(text.as_bytes())
                .map(Operand::Lit)
                .ok_or_else(|| format!("{what} must be base64 encoded"))
        }
    }
}

pub fn prep_aes_gcm_dec(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let bits = match args.first() {
        Some(Arg::Int(v)) => *v,
        _ => return Err("the key size must be 128 or 256 (bits)".into()),
    };
    match bits {
        128 | 256 => {}
        192 => return Err("AES-192-GCM is not available".into()),
        _ => return Err("key size must be 128, 192 or 256 (bits)".into()),
    }
    let bits = u16::try_from(bits).map_err(|_| "key size must be 128 or 256 (bits)".to_owned())?;
    Ok(Data::Aead(Box::new(AeadSpec {
        bits,
        nonce: operand(args, 1, "nonce")?,
        key: operand(args, 2, "key")?,
        tag: operand(args, 3, "aead_tag")?,
        aad: if args.len() > 4 { Some(operand(args, 4, "aad")?) } else { None },
    })))
}

/// The bytes of an operand at evaluation time. A variable holds base64 text.
fn operand_bytes(op: &Operand, ctx: &dyn Ctx) -> Option<Vec<u8>> {
    match op {
        Operand::Lit(b) => Some(b.clone()),
        Operand::Var(name) => {
            let text = bytes_of(ctx.var(name)?)?;
            b64_std_decode(text.as_ref())
        }
    }
}

/// Decrypts the input with the configured key. Returns no value when the tag does not verify,
/// as HAProxy does, and also when a parameter has a size `ring` cannot take: a nonce that is not
/// 96 bits (HAProxy accepts other sizes, which this does not reproduce), a tag that is not 16
/// bytes, or a key shorter than the cipher's.
pub fn c_aes_gcm_dec<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Aead(spec) = &p.data else { return None };
    let (alg, key_len) = if spec.bits == 256 {
        (&aead::AES_256_GCM, 32)
    } else {
        (&aead::AES_128_GCM, 16)
    };
    let nonce = operand_bytes(&spec.nonce, ctx)?;
    let key = operand_bytes(&spec.key, ctx)?;
    let tag = operand_bytes(&spec.tag, ctx)?;
    let aad = match &spec.aad {
        Some(op) => operand_bytes(op, ctx)?,
        None => Vec::new(),
    };
    let nonce = aead::Nonce::try_assume_unique_for_key(&nonce).ok()?;
    if key.len() < key_len || tag.len() != 16 {
        return None;
    }
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(alg, &key[..key_len]).ok()?);
    // `ring` opens a message whose tag follows the ciphertext.
    let mut buf = bytes_of(s)?.into_owned();
    buf.extend_from_slice(&tag);
    let plain_len = key
        .open_in_place(nonce, aead::Aad::from(&aad[..]), &mut buf[..])
        .ok()?
        .len();
    buf.truncate(plain_len);
    Some(Sample::Bin(Cow::Owned(buf)))
}

// --- jwt_verify_secret (src/jwt.c) --------------------------------------------------------------

/// A text argument (the algorithm name): literal, or read from a variable per sample.
#[derive(Debug, Clone)]
pub enum Text {
    Lit(String),
    Var(String),
}

/// The configured `jwt_verify_secret(alg, secret)`. The secret is the raw key: decode it first
/// with `b64dec` when it is base64, as the documentation's example does.
#[derive(Debug, Clone)]
pub struct JwtSpec {
    alg: Text,
    secret: Operand,
}

fn text_arg(args: &[Arg], idx: usize, what: &str) -> Result<Text, String> {
    match args.get(idx) {
        Some(Arg::Str(name)) if is_var_name(name) => Ok(Text::Var(name.clone())),
        Some(_) => Ok(Text::Lit(arg_literal(args, idx).unwrap_or_default())),
        None => Err(format!("missing {what}")),
    }
}

/// `jwt_verify_secret`'s secret: a literal is taken as its bytes, a variable as its bytes.
fn raw_operand(args: &[Arg], idx: usize) -> Result<Operand, String> {
    match args.get(idx) {
        Some(Arg::Str(name)) if is_var_name(name) => Ok(Operand::Var(name.clone())),
        Some(_) => Ok(Operand::Lit(arg_literal(args, idx).unwrap_or_default().into_bytes())),
        None => Err("missing secret".into()),
    }
}

pub fn prep_jwt_verify_secret(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    Ok(Data::Jwt(Box::new(JwtSpec {
        alg: text_arg(args, 0, "algorithm")?,
        secret: raw_operand(args, 1)?,
    })))
}

/// Raw operand bytes at evaluation time: the literal, or the variable's bytes (no decoding).
fn raw_bytes(op: &Operand, ctx: &dyn Ctx) -> Option<Vec<u8>> {
    match op {
        Operand::Lit(b) => Some(b.clone()),
        Operand::Var(name) => Some(bytes_of(ctx.var(name)?)?.into_owned()),
    }
}

/// The verification status codes of jwt.c (`enum jwt_vrfy_status`).
const VRFY_KO: i64 = 0;
const VRFY_OK: i64 = 1;
const VRFY_UNKNOWN_ALG: i64 = -1;
const VRFY_UNMANAGED_ALG: i64 = -2;
const VRFY_INVALID_TOKEN: i64 = -3;

/// `jwt_verify` in jwt.c, for the secret mode: only the HMAC algorithms, and `none` is refused
/// unless the global option allows it (off by default, and not configurable here).
fn jwt_verify_secret(token: &[u8], alg: &str, key: &[u8]) -> i64 {
    let hmac_alg = match alg {
        "HS256" => hmac::HMAC_SHA256,
        "HS384" => hmac::HMAC_SHA384,
        "HS512" => hmac::HMAC_SHA512,
        "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "ES512" | "PS256" | "PS384" | "PS512" => {
            return VRFY_UNMANAGED_ALG;
        }
        "none" => return VRFY_UNMANAGED_ALG,
        _ => return VRFY_UNKNOWN_ALG,
    };
    // Compact serialization: exactly two dots. The signature is the third part.
    let dots: Vec<usize> = token.iter().enumerate().filter(|(_, c)| **c == b'.').map(|(i, _)| i).collect();
    if dots.len() != 2 {
        return VRFY_INVALID_TOKEN;
    }
    let signing_input = &token[..dots[1]];
    let segment = &token[dots[1] + 1..];
    if segment.is_empty() {
        return VRFY_INVALID_TOKEN;
    }
    let Some(sig) = b64_url_decode(segment) else {
        return VRFY_INVALID_TOKEN;
    };
    let key = hmac::Key::new(hmac_alg, key);
    if hmac::verify(&key, signing_input, &sig).is_ok() { VRFY_OK } else { VRFY_KO }
}

pub fn c_jwt_verify_secret<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Jwt(spec) = &p.data else { return None };
    let alg = match &spec.alg {
        Text::Lit(a) => a.clone(),
        Text::Var(name) => String::from_utf8(bytes_of(ctx.var(name)?)?.into_owned()).ok()?,
    };
    let key = raw_bytes(&spec.secret, ctx)?;
    let token = bytes_of(s)?;
    Some(Sample::Int(jwt_verify_secret(&token, &alg, &key)))
}
