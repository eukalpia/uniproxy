//! Hash converters: digests, HMAC, SHA, CRC, djb2, sdbm, xxhash, wt6 and the avalanche argument.

use std::borrow::Cow;
use std::sync::Arc;

use ring::{digest, hmac};

use super::encode::b64_std_decode;
use super::{Data, PrepEnv, Prepared, Scratch, arg_literal, bytes_of, bytes_operand, int_operand, int_out, is_var_name};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

// ---------------------------------------------------------------------------------------------
// Digests, HMAC and non-cryptographic hashes.
// ---------------------------------------------------------------------------------------------

/// Maps an OpenSSL-style digest name to a `ring` algorithm. Only the algorithms `ring` provides
/// are accepted; others fail at configuration time.
fn digest_alg(name: &str) -> Result<&'static digest::Algorithm, String> {
    match name.to_ascii_lowercase().as_str() {
        "sha1" => Ok(&digest::SHA1_FOR_LEGACY_USE_ONLY),
        "sha256" => Ok(&digest::SHA256),
        "sha384" => Ok(&digest::SHA384),
        "sha512" => Ok(&digest::SHA512),
        other => Err(format!("digest '{other}' is not available (sha1, sha256, sha384, sha512)")),
    }
}

fn hmac_alg(name: &str) -> Result<&'static hmac::Algorithm, String> {
    match name.to_ascii_lowercase().as_str() {
        "sha1" => Ok(&hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        "sha256" => Ok(&hmac::HMAC_SHA256),
        "sha384" => Ok(&hmac::HMAC_SHA384),
        "sha512" => Ok(&hmac::HMAC_SHA512),
        other => Err(format!("HMAC algorithm '{other}' is not available")),
    }
}

pub(super) fn prep_digest(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let name = arg_literal(args, 0).ok_or("expects an algorithm name")?;
    Ok(Data::Digest(digest_alg(&name)?))
}

pub(super) fn prep_sha2(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let alg = match args.first() {
        None | Some(Arg::Int(256)) => &digest::SHA256,
        Some(Arg::Int(384)) => &digest::SHA384,
        Some(Arg::Int(512)) => &digest::SHA512,
        Some(Arg::Int(224)) => return Err("SHA-224 is not available".into()),
        Some(_) => return Err("bits must be 256, 384 or 512".into()),
    };
    Ok(Data::Digest(alg))
}

pub(super) fn c_digest<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Digest(alg) = p.data else { return None };
    let d = digest::digest(alg, &bytes_of(s)?);
    Some(Sample::Bin(Cow::Owned(d.as_ref().to_vec())))
}

pub(super) fn prep_hmac(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let alg_name = arg_literal(args, 0).ok_or("expects an algorithm name")?;
    let alg = hmac_alg(&alg_name)?;
    // A literal key must be base64; a variable key is decoded at evaluation time.
    let key = match args.get(1) {
        Some(Arg::Str(k)) if !is_var_name(k) => Some(Arc::from(
            b64_std_decode(k.as_bytes()).ok_or("key must be base64 encoded")?,
        )),
        Some(Arg::Int(v)) => Some(Arc::from(
            b64_std_decode(v.to_string().as_bytes()).ok_or("key must be base64 encoded")?,
        )),
        Some(_) => None,
        None => return Err("expects a key".into()),
    };
    Ok(Data::Hmac { alg, key })
}

pub(super) fn c_hmac<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Hmac { alg, key } = &p.data else { return None };
    let key_bytes: Vec<u8> = match key {
        Some(k) => k.to_vec(),
        None => {
            let raw = bytes_operand(p, 1, c)?;
            b64_std_decode(raw.as_ref())?
        }
    };
    let k = hmac::Key::new(**alg, &key_bytes);
    let tag = hmac::sign(&k, &bytes_of(s)?);
    Some(Sample::Bin(Cow::Owned(tag.as_ref().to_vec())))
}

pub(super) fn c_sha1<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &bytes_of(s)?);
    Some(Sample::Bin(Cow::Owned(d.as_ref().to_vec())))
}

pub(super) fn c_sha2<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Digest(alg) = p.data else { return None };
    let d = digest::digest(alg, &bytes_of(s)?);
    Some(Sample::Bin(Cow::Owned(d.as_ref().to_vec())))
}

/// The optional `avalanche` argument of the hashes: a literal integer, and any non-zero value
/// applies [`full_hash`] to the result (sample.c, `if (arg_p->data.sint)`).
pub(super) fn prep_avalanche(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match args.first() {
        None => Ok(Data::Flag(false)),
        Some(Arg::Int(v)) => Ok(Data::Flag(*v != 0)),
        Some(_) => Err("the avalanche argument must be an integer".into()),
    }
}

/// HAProxy's `__full_hash` (include/haproxy/intops.h): Bob Jenkins' integer avalanche, then a
/// multiplication by 3/4 of 2^32 (3221225473) to spread the result over the whole range.
fn full_hash(a: u32) -> u32 {
    let mut a = a.wrapping_add(0x7ed5_5d16).wrapping_add(a << 12);
    a = (a ^ 0xc761_c23c) ^ (a >> 19);
    a = a.wrapping_add(0x1656_67b1).wrapping_add(a << 5);
    a = a.wrapping_add(0xd3a2_646c) ^ (a << 9);
    a = a.wrapping_add(0xfd70_46c5).wrapping_add(a << 3);
    a = (a ^ 0xb55a_4f09) ^ (a >> 16);
    a.wrapping_mul(3_221_225_473)
}

/// The output of a 32-bit hash, avalanched when the converter was configured with a non-zero
/// argument.
fn hash_out(p: &Prepared, h: u32) -> Option<Sample<'static>> {
    let avalanche = matches!(p.data, Data::Flag(true));
    int_out(i64::from(if avalanche { full_hash(h) } else { h }))
}

fn wt6(data: &[u8]) -> u32 {
    let mut h0: u32 = 0xa53c_965a;
    let mut h1: u32 = 0x5ca6_953a;
    let mut step0: u32 = 6;
    let mut step1: u32 = 18;
    for &t in data {
        let t = u32::from(t);
        h0 = !(h0 ^ t);
        h1 = !(h1.wrapping_add(t));
        // `(x << n) | (x >> (32 - n))` is a rotation; rotate_left also gives the right answer for
        // n = 0, where the C expression shifts by 32 (undefined, and h1 on the targets HAProxy
        // runs on).
        let t = h1.rotate_left(step0);
        h1 = h0.rotate_left(step1);
        h0 = t;
        let t = ((h0 >> 16) ^ h1) & 0xffff;
        step0 = t & 0x1f;
        step1 = t >> 11;
    }
    h0 ^ h1
}

pub(super) fn c_wt6<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, wt6(&bytes_of(s)?))
}

const fn crc_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = crc_table(0xEDB8_8320);
static CRC32C_TABLE: [u32; 256] = crc_table(0x82F6_3B78);

/// CRC-32C (Castagnoli), as in the PROXY protocol.
pub fn crc32c(data: &[u8]) -> u32 {
    crc_with(&CRC32C_TABLE, data)
}

fn crc_with(table: &[u32; 256], data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = table[usize::try_from((c ^ u32::from(b)) & 0xFF).unwrap_or(0)] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

fn djb2(data: &[u8]) -> u32 {
    data.iter()
        .fold(5381u32, |h, &c| h.wrapping_mul(33).wrapping_add(u32::from(c)))
}

fn sdbm(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |h, &c| {
        u32::from(c)
            .wrapping_add(h << 6)
            .wrapping_add(h << 16)
            .wrapping_sub(h)
    })
}

const XXH32_P1: u32 = 0x9E37_79B1;
const XXH32_P2: u32 = 0x85EB_CA77;
const XXH32_P3: u32 = 0xC2B2_AE3D;
const XXH32_P4: u32 = 0x27D4_EB2F;
const XXH32_P5: u32 = 0x1656_67B1;

fn xxh32_round(acc: u32, lane: u32) -> u32 {
    acc.wrapping_add(lane.wrapping_mul(XXH32_P2))
        .rotate_left(13)
        .wrapping_mul(XXH32_P1)
}

fn read_u32_le(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// XXH32, the 32-bit XXHash of the public specification.
pub(super) fn xxh32(data: &[u8], seed: u32) -> u32 {
    let len = data.len();
    let mut i = 0usize;
    let mut h = if len >= 16 {
        let mut v1 = seed.wrapping_add(XXH32_P1).wrapping_add(XXH32_P2);
        let mut v2 = seed.wrapping_add(XXH32_P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH32_P1);
        while i + 16 <= len {
            v1 = xxh32_round(v1, read_u32_le(data, i));
            v2 = xxh32_round(v2, read_u32_le(data, i + 4));
            v3 = xxh32_round(v3, read_u32_le(data, i + 8));
            v4 = xxh32_round(v4, read_u32_le(data, i + 12));
            i += 16;
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        seed.wrapping_add(XXH32_P5)
    };
    h = h.wrapping_add(len as u32);
    while i + 4 <= len {
        h = h.wrapping_add(read_u32_le(data, i).wrapping_mul(XXH32_P3));
        h = h.rotate_left(17).wrapping_mul(XXH32_P4);
        i += 4;
    }
    while i < len {
        h = h.wrapping_add(u32::from(data[i]).wrapping_mul(XXH32_P5));
        h = h.rotate_left(11).wrapping_mul(XXH32_P1);
        i += 1;
    }
    h ^= h >> 15;
    h = h.wrapping_mul(XXH32_P2);
    h ^= h >> 13;
    h = h.wrapping_mul(XXH32_P3);
    h ^= h >> 16;
    h
}

const XXH64_P1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH64_P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH64_P3: u64 = 0x1656_67B1_9E37_79F9;
const XXH64_P4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH64_P5: u64 = 0x27D4_EB2F_1656_67C5;

fn xxh64_round(acc: u64, lane: u64) -> u64 {
    acc.wrapping_add(lane.wrapping_mul(XXH64_P2))
        .rotate_left(31)
        .wrapping_mul(XXH64_P1)
}

fn xxh64_merge(acc: u64, v: u64) -> u64 {
    (acc ^ xxh64_round(0, v)).wrapping_mul(XXH64_P1).wrapping_add(XXH64_P4)
}

fn read_u64_le(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

/// XXH64, the 64-bit XXHash of the public specification.
pub(super) fn xxh64(data: &[u8], seed: u64) -> u64 {
    let len = data.len();
    let mut i = 0usize;
    let mut h = if len >= 32 {
        let mut v1 = seed.wrapping_add(XXH64_P1).wrapping_add(XXH64_P2);
        let mut v2 = seed.wrapping_add(XXH64_P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH64_P1);
        while i + 32 <= len {
            v1 = xxh64_round(v1, read_u64_le(data, i));
            v2 = xxh64_round(v2, read_u64_le(data, i + 8));
            v3 = xxh64_round(v3, read_u64_le(data, i + 16));
            v4 = xxh64_round(v4, read_u64_le(data, i + 24));
            i += 32;
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = xxh64_merge(h, v1);
        h = xxh64_merge(h, v2);
        h = xxh64_merge(h, v3);
        xxh64_merge(h, v4)
    } else {
        seed.wrapping_add(XXH64_P5)
    };
    h = h.wrapping_add(len as u64);
    while i + 8 <= len {
        h ^= xxh64_round(0, read_u64_le(data, i));
        h = h.rotate_left(27).wrapping_mul(XXH64_P1).wrapping_add(XXH64_P4);
        i += 8;
    }
    if i + 4 <= len {
        h ^= u64::from(read_u32_le(data, i)).wrapping_mul(XXH64_P1);
        h = h.rotate_left(23).wrapping_mul(XXH64_P2).wrapping_add(XXH64_P3);
        i += 4;
    }
    while i < len {
        h ^= u64::from(data[i]).wrapping_mul(XXH64_P5);
        h = h.rotate_left(11).wrapping_mul(XXH64_P1);
        i += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(XXH64_P2);
    h ^= h >> 29;
    h = h.wrapping_mul(XXH64_P3);
    h ^= h >> 32;
    h
}

pub(super) fn c_djb2<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, djb2(&bytes_of(s)?))
}

pub(super) fn c_sdbm<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, sdbm(&bytes_of(s)?))
}

pub(super) fn c_crc32<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, crc_with(&CRC32_TABLE, &bytes_of(s)?))
}

pub(super) fn c_crc32c<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, crc32c(&bytes_of(s)?))
}

pub(super) fn c_xxh32<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    // Truncated like the C cast of the signed argument (sample.c stores it as an unsigned int).
    let seed = match p.args.first() {
        Some(_) => int_operand(p, 0, c)? as u32,
        None => 0,
    };
    int_out(i64::from(xxh32(&bytes_of(s)?, seed)))
}

pub(super) fn c_xxh64<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let seed = match p.args.first() {
        Some(_) => int_operand(p, 0, c)? as u64,
        None => 0,
    };
    // Signed 64-bit output, as documented.
    int_out(xxh64(&bytes_of(s)?, seed) as i64)
}

/// XXH3 64-bit with seed (the `xxhash-rust` crate, checked against the C reference in the tests).
pub(super) fn c_xxh3<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let seed = match p.args.first() {
        Some(_) => int_operand(p, 0, c)? as u64,
        None => 0,
    };
    int_out(xxhash_rust::xxh3::xxh3_64_with_seed(&bytes_of(s)?, seed) as i64)
}
