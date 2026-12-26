//! Certificate chains, DER, one certificate after another, leaf first. `ssl_s_chain_der` has all that the server sent,
//! `ssl_c_chain_der` what was verified of that which the client sent, up to the root CA that `ssl_c_r_dn` names.

use std::borrow::Cow;

use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::x509::X509Name;

use super::dn_text;
use crate::ctx::Ctx;
use crate::fact::Fact;
use crate::sample::{Arg, Sample};

/// The first certificate of a chain of DER, without the rest. `None` if it does not parse.
pub(in crate::fetch) fn first(chain: &[u8]) -> Option<&[u8]> {
    let (rest, _) = X509Certificate::from_der(chain).ok()?;
    chain.get(..chain.len() - rest.len())
}

/// `ssl_c_chain_der`: the client's certificate, and those above it that it has sent.
pub(in crate::fetch) fn client<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bin(Cow::Borrowed(super::super::bytes_fact(ctx, Fact::ClientChain)?)))
}

/// `ssl_s_chain_der`: the chain of the backend server, as it was sent.
pub(in crate::fetch) fn server<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bin(Cow::Borrowed(super::super::bytes_fact(ctx, Fact::BackendChain)?)))
}

/// `ssl_c_r_dn([<entry>[,<occ>[,<format>]]])`: the name of the root CA that the client's certificate was verified up to.
pub(in crate::fetch) fn root_dn<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let (_, name) = X509Name::from_der(super::super::bytes_fact(ctx, Fact::ClientRoot)?).ok()?;
    dn_text(&name, args)
}
