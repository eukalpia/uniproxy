//! Certificate chains. `ssl_c_chain_der` and `ssl_s_chain_der` give the DER of each certificate
//! the peer sent, one after another, leaf first. `ssl_c_r_dn` names the root CA that the
//! client's chain leads to.

use std::borrow::Cow;

use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use super::dn_text;
use crate::ctx::Ctx;
use crate::fact::Fact;
use crate::sample::{Arg, Sample};

/// The first certificate of a chain of DER, without the rest. `None` if it does not parse.
pub(in crate::fetch) fn first(chain: &[u8]) -> Option<&[u8]> {
    let (rest, _) = X509Certificate::from_der(chain).ok()?;
    chain.get(..chain.len() - rest.len())
}

/// `ssl_c_chain_der`: the client's chain, as it was sent.
pub(in crate::fetch) fn client<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bin(Cow::Borrowed(super::super::bytes_fact(ctx, Fact::ClientChain)?)))
}

/// `ssl_s_chain_der`: the chain of the backend server, as it was sent.
pub(in crate::fetch) fn server<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bin(Cow::Borrowed(super::super::bytes_fact(ctx, Fact::BackendChain)?)))
}

/// `ssl_c_r_dn([<entry>[,<occ>[,<format>]]])`: the name of the root CA of the client's chain.
/// The chain was verified by the handshake, so the root is the issuer of the last certificate of
/// the path: the one that the walk from the leaf up through the sent certificates reaches. A
/// root that the client sent is its own issuer, so the same name comes out.
pub(in crate::fetch) fn root_dn<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let mut certs = Vec::new();
    let mut rest = super::super::bytes_fact(ctx, Fact::ClientChain)?;
    while !rest.is_empty() {
        let (next, cert) = X509Certificate::from_der(rest).ok()?;
        certs.push(cert);
        rest = next;
    }
    let mut at = 0;
    for _ in 0..certs.len() {
        let issuer = certs[at].tbs_certificate.issuer.as_raw();
        if issuer == certs[at].tbs_certificate.subject.as_raw() {
            break;
        }
        let up = certs.iter().position(|c| c.tbs_certificate.subject.as_raw() == issuer);
        match up {
            Some(i) => at = i,
            None => break,
        }
    }
    dn_text(&certs.get(at)?.tbs_certificate.issuer, args)
}
