//! The ClientHello fetches of 7.3.4: what the client offered, as HAProxy captures it. The hello is
//! the one that the TLS layer kept (`Ctx::client_hello`); a rule that reads one of these makes the
//! handshakes keep it (see `wants`). Without a TLS connection, or without a hello, there is no
//! sample.
//!
//! The filter argument drops GREASE values (RFC 8701) from a list of 2-byte values, as HAProxy's
//! `exclude_tls_grease` does. `ssl_fc_cipherlist_xxh` is XXH64 (seed 0) of the whole list, with
//! GREASE values in it, as HAProxy computes it.

use std::borrow::Cow;

use xxhash_rust::xxh64::xxh64;

use super::suite_names::openssl_name;
use crate::ctx::Ctx;
use crate::fact::Fact;
use crate::sample::{Arg, Sample};
use crate::tls::{ClientHello, client_hello};
use crate::wire::Parse;

/// The hello of the connection, parsed. `None` without one, or when it does not parse.
fn hello(ctx: &dyn Ctx) -> Option<ClientHello<'_>> {
    match client_hello(super::bytes_fact(ctx, Fact::ClientHello)?) {
        Parse::Complete(h) => Some(h),
        Parse::Partial | Parse::Invalid => None,
    }
}

/// Whether the filter argument (`0` or `1`) asks for GREASE values to be left out.
fn filtered(args: &[Arg]) -> bool {
    matches!(args.first(), Some(Arg::Int(v)) if *v != 0)
}

/// `list` without the GREASE pairs; a trailing odd byte is kept, as HAProxy keeps it.
fn without_grease(list: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(list.len());
    let (pairs, rest) = list.as_chunks::<2>();
    for pair in pairs {
        if !is_grease(pair) {
            out.extend_from_slice(pair);
        }
    }
    out.extend_from_slice(rest);
    out
}

/// RFC 8701: the two bytes are the same and the low nibble of each is 0xa (0x0a0a, 0x1a1a, ...).
fn is_grease(pair: &[u8]) -> bool {
    pair[0] == pair[1] && pair[0] & 0x0f == 0x0a
}

/// A list of the hello, raw or without its GREASE values.
fn list_sample(list: &[u8], args: &[Arg]) -> Sample<'static> {
    let bytes = if filtered(args) { without_grease(list) } else { list.to_vec() };
    Sample::Bin(Cow::Owned(bytes))
}

/// The suite ids, two bytes each, as the client sent them.
fn cipher_bytes(ctx: &dyn Ctx) -> Option<&[u8]> {
    Some(hello(ctx)?.cipher_suites)
}

/// `ssl_fc_cipherlist_bin([<filter_option>])`: the cipher suite ids the client offered.
pub(in crate::fetch) fn cipherlist_bin<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let list = cipher_bytes(ctx)?;
    Some(match filtered(args) {
        true => Sample::Bin(Cow::Owned(without_grease(list))),
        false => Sample::Bin(Cow::Borrowed(list)),
    })
}

/// `ssl_fc_cipherlist_hex([<filter_option>])`: the same, as upper-case hexadecimal.
pub(in crate::fetch) fn cipherlist_hex<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let Some(Sample::Bin(bin)) = cipherlist_bin(ctx, args) else { return None };
    Some(Sample::Str(Cow::Owned(hex_upper(&bin).into_bytes())))
}

/// Upper-case hexadecimal, as HAProxy's `dump_binary` writes it.
fn hex_upper(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// `ssl_fc_cipherlist_str([<filter_option>])`: the OpenSSL names, comma separated. An id that
/// OpenSSL does not name is `UNKNOWN(xxxx)` in hexadecimal.
pub(in crate::fetch) fn cipherlist_str<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let Some(Sample::Bin(bin)) = cipherlist_bin(ctx, args) else { return None };
    let names: Vec<String> = bin
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let id = u16::from_be_bytes(*pair);
            openssl_name(id).map_or_else(|| format!("UNKNOWN({id:04x})"), str::to_owned)
        })
        .collect();
    Some(Sample::Str(Cow::Owned(names.join(",").into_bytes())))
}

/// `ssl_fc_cipherlist_xxh`: XXH64 of the cipher list, all of it.
pub(in crate::fetch) fn cipherlist_xxh<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(xxh64(cipher_bytes(ctx)?, 0) as i64))
}

/// `ssl_fc_extlist_bin([<filter_option>])`: the types of the extensions, in the order sent, two
/// bytes each.
pub(in crate::fetch) fn extlist_bin<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let block = hello(ctx)?.extensions;
    let mut types = Vec::new();
    let mut rest = block;
    while let [t0, t1, l0, l1, tail @ ..] = rest {
        types.extend_from_slice(&[*t0, *t1]);
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        rest = tail.get(len..)?;
    }
    Some(list_sample(&types, args))
}

/// `ssl_fc_eclist_bin([<filter_option>])`: the supported groups, as sent.
pub(in crate::fetch) fn eclist_bin<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    Some(list_sample(hello(ctx)?.supported_groups?, args))
}

/// `ssl_fc_ecformats_bin`: the EC point formats, as sent.
pub(in crate::fetch) fn ecformats_bin<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bin(Cow::Borrowed(hello(ctx)?.ec_formats?)))
}

/// `ssl_fc_sigalgs_bin([<filter_option>])`: the signature algorithms, as sent.
pub(in crate::fetch) fn sigalgs_bin<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    Some(list_sample(hello(ctx)?.sigalgs?, args))
}

/// `ssl_fc_supported_versions_bin([<filter_option>])`: the supported versions, as sent.
pub(in crate::fetch) fn supported_versions_bin<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    Some(list_sample(hello(ctx)?.supported_versions?, args))
}

/// `ssl_fc_protocol_hello_id`: the version of the hello (`legacy_version`), as HAProxy reads it.
pub(in crate::fetch) fn protocol_hello_id<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(i64::from(hello(ctx)?.legacy_version)))
}
