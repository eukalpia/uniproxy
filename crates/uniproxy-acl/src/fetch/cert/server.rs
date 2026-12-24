//! `ssl_s_*`: the certificate that the backend server presented. These are the fields of the client
//! certificate fetches, read from the first certificate of the server's chain (see `Side`).

use super::{Side, dn_sample, key_alg_of, leaf, serial_of, sha1_of, sig_alg_of, validity, version_of};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// `ssl_s_der`: the DER of the server's certificate.
pub(in crate::fetch) fn der<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let (der, _) = leaf(ctx, Side::Server)?;
    Some(Sample::Bin(std::borrow::Cow::Borrowed(der)))
}

/// `ssl_s_s_dn([<entry>[,<occ>[,<format>]]])`: the subject of the server's certificate.
pub(in crate::fetch) fn s_dn<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    dn_sample(ctx, Side::Server, false, args)
}

/// `ssl_s_i_dn([<entry>[,<occ>[,<format>]]])`: the issuer of the server's certificate.
pub(in crate::fetch) fn i_dn<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    dn_sample(ctx, Side::Server, true, args)
}

/// `ssl_s_serial`: the serial number, as for `ssl_c_serial`.
pub(in crate::fetch) fn serial<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    serial_of(ctx, Side::Server)
}

/// `ssl_s_sha1`: the SHA-1 digest of the server's certificate.
pub(in crate::fetch) fn sha1<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    sha1_of(ctx, Side::Server)
}

/// `ssl_s_notbefore`: the start of validity.
pub(in crate::fetch) fn notbefore<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    validity(ctx, Side::Server, false)
}

/// `ssl_s_notafter`: the end of validity.
pub(in crate::fetch) fn notafter<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    validity(ctx, Side::Server, true)
}

/// `ssl_s_version`: the X.509 version, as for `ssl_c_version`.
pub(in crate::fetch) fn version<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    version_of(ctx, Side::Server)
}

/// `ssl_s_sig_alg`: the signature algorithm's name.
pub(in crate::fetch) fn sig_alg<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    sig_alg_of(ctx, Side::Server)
}

/// `ssl_s_key_alg`: the public key's algorithm's name.
pub(in crate::fetch) fn key_alg<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    key_alg_of(ctx, Side::Server)
}
