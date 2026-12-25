//! `aes_cbc_enc` and `aes_cbc_dec` (configuration.txt 7.3.1): AES in CBC mode with PKCS#7 padding,
//! as HAProxy's `aes_process` runs it through OpenSSL. The nonce is the IV: a shorter one is padded
//! with zeroes, a longer one is cut to 16 bytes. The key is cut to the size the bits name.

use std::borrow::Cow;

use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};

use super::crypto::{Operand, operand, operand_bytes};
use super::{Data, PrepEnv, Prepared, Scratch};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

const IV_LEN: usize = 16;

/// The parameters of `aes_cbc_enc(bits,nonce,key)` or `aes_cbc_dec`.
#[derive(Debug, Clone)]
pub struct CbcSpec {
    bits: u16,
    nonce: Operand,
    key: Operand,
    decrypt: bool,
}

fn prep(args: &[Arg], decrypt: bool) -> Result<Data, String> {
    let bits = match args.first() {
        Some(Arg::Int(v)) => *v,
        _ => return Err("the key size must be 128, 192 or 256 (bits)".into()),
    };
    let bits = match bits {
        128 | 192 | 256 => bits as u16,
        _ => return Err("key size must be 128, 192 or 256 (bits)".into()),
    };
    if args.len() > 3 {
        // HAProxy takes an AAD here and hands it to OpenSSL, which does not authenticate CBC with it.
        return Err("the AAD parameter is for the GCM converters only".into());
    }
    Ok(Data::AesCbc(Box::new(CbcSpec { bits, nonce: operand(args, 1, "nonce")?, key: operand(args, 2, "key")?, decrypt })))
}

pub fn prep_aes_cbc_enc(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    prep(args, false)
}

pub fn prep_aes_cbc_dec(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    prep(args, true)
}

/// Runs the cipher. No value when the key is too short, or when the input does not have the padding
/// of a whole number of blocks.
pub(super) fn run(bits: u16, key: &[u8], iv: &[u8], input: &[u8], decrypt: bool) -> Option<Vec<u8>> {
    let key_len = usize::from(bits) / 8;
    let key = key.get(..key_len)?;
    let mut block_iv = [0u8; IV_LEN];
    let n = iv.len().min(IV_LEN);
    block_iv[..n].copy_from_slice(&iv[..n]);
    match (bits, decrypt) {
        (128, false) => Some(cbc::Encryptor::<Aes128>::new_from_slices(key, &block_iv).ok()?.encrypt_padded_vec::<Pkcs7>(input)),
        (192, false) => Some(cbc::Encryptor::<Aes192>::new_from_slices(key, &block_iv).ok()?.encrypt_padded_vec::<Pkcs7>(input)),
        (256, false) => Some(cbc::Encryptor::<Aes256>::new_from_slices(key, &block_iv).ok()?.encrypt_padded_vec::<Pkcs7>(input)),
        (128, true) => cbc::Decryptor::<Aes128>::new_from_slices(key, &block_iv).ok()?.decrypt_padded_vec::<Pkcs7>(input).ok(),
        (192, true) => cbc::Decryptor::<Aes192>::new_from_slices(key, &block_iv).ok()?.decrypt_padded_vec::<Pkcs7>(input).ok(),
        (256, true) => cbc::Decryptor::<Aes256>::new_from_slices(key, &block_iv).ok()?.decrypt_padded_vec::<Pkcs7>(input).ok(),
        _ => None,
    }
}

/// `aes_cbc_enc` and `aes_cbc_dec`: the input is the text, the output is raw bytes.
pub fn c_aes_cbc<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::AesCbc(spec) = &p.data else { return None };
    let iv = operand_bytes(&spec.nonce, ctx)?;
    let key = operand_bytes(&spec.key, ctx)?;
    let input = super::bytes_of(s)?;
    let out = run(spec.bits, &key, &iv, &input, spec.decrypt)?;
    Some(Sample::Bin(Cow::Owned(out)))
}
