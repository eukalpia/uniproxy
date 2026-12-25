//! AEAD decryption for `aes_gcm_dec` (configuration.txt 7.3.1). The cipher is `ring`'s AES-GCM,
//! which only takes 96-bit nonces and 128- or 256-bit keys (no AES-192 in `ring`). The
//! encrypting converter `aes_gcm_enc` stores the tag in a variable, which the evaluation context
//! cannot take, so it is not provided. The CBC converters need raw AES blocks, which `ring` does
//! not expose, so they are not provided either.

use std::borrow::Cow;

use ring::aead;

use super::encode::b64_std_decode;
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

pub(super) fn operand(args: &[Arg], idx: usize, what: &str) -> Result<Operand, String> {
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
pub(super) fn operand_bytes(op: &Operand, ctx: &dyn Ctx) -> Option<Vec<u8>> {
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

/// `aes_gcm_enc(bits,nonce,key,aead_tag[,aad])`: the tag goes base64 encoded into the variable
/// `aead_tag`, which is why the converter is only for rules (see [`super::Effect`]).
pub fn prep_aes_gcm_enc(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    let Some(Arg::Str(tag)) = args.get(3) else { return Err("the tag must be a variable name".into()) };
    if !is_var_name(tag) {
        return Err("the tag must be a variable name".into());
    }
    let tag: std::sync::Arc<str> = tag.as_str().into();
    let Data::Aead(spec) = prep_aes_gcm_dec(args, env)? else { return Err("aes_gcm_enc: bad arguments".into()) };
    Ok(Data::AeadSeal { spec, tag })
}

/// Seals the input with the configured key and nonce, and stores the tag in its variable.
pub fn c_aes_gcm_enc<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    use base64::Engine as _;
    let Data::AeadSeal { spec, tag } = &p.data else { return None };
    let (alg, key_len) = if spec.bits == 256 { (&aead::AES_256_GCM, 32) } else { (&aead::AES_128_GCM, 16) };
    let nonce = operand_bytes(&spec.nonce, ctx)?;
    let key = operand_bytes(&spec.key, ctx)?;
    let aad = match &spec.aad {
        Some(op) => operand_bytes(op, ctx)?,
        None => Vec::new(),
    };
    let nonce = aead::Nonce::try_assume_unique_for_key(&nonce).ok()?;
    if key.len() < key_len {
        return None;
    }
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(alg, &key[..key_len]).ok()?);
    let mut buf = bytes_of(s)?.into_owned();
    let tagv = key.seal_in_place_separate_tag(nonce, aead::Aad::from(&aad[..]), &mut buf).ok()?;
    let text = base64::engine::general_purpose::STANDARD.encode(tagv.as_ref());
    ctx.write_var(tag, Some(Sample::Str(Cow::Owned(text.into_bytes()))));
    Some(Sample::Bin(Cow::Owned(buf)))
}
