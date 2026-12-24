//! Certificate fetches (`ssl_c_*` and `ssl_f_*`, HAProxy 7.3.4), read from DER certificates.
//!
//! `ssl_c_*` read the verified client certificate ([`Ctx::ssl_client_cert`]); `ssl_f_*` read the
//! certificate the proxy presents on the front connection ([`Ctx::ssl_front_cert`]). Both are
//! DER. The semantics are HAProxy's (`ssl_sample.c`, `ssl_utils.c`). Values HAProxy copies from
//! the certificate are copied the same way. The certificate is parsed once per fetch with
//! x509-parser. A DER that does not parse as exactly one certificate (trailing bytes included)
//! gives no sample, and nothing here panics on malformed input.
//!
//! A client certificate that fails verification aborts the handshake in this proxy (no
//! `crt-ignore-err`), so the error fetches always report 0 on a TLS connection; see [`zero`].

pub(super) mod chain;
mod dn;
mod san;
pub(super) mod server;

use std::borrow::Cow;

use ring::digest;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ParsedExtension;
use x509_parser::x509::X509Name;
use x509_parser::oid_registry::OID_X509_EXT_CERTIFICATE_POLICIES;
use x509_parser::prelude::FromDer;

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// Which certificate a fetch reads: `ssl_c_*` the client's, `ssl_f_*` the one presented, `ssl_s_*`
/// the one the backend server presented (the first of its chain).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Front,
    Server,
}

/// The certificate of `side`, DER, when the context has one.
fn source(ctx: &dyn Ctx, side: Side) -> Option<&[u8]> {
    match side {
        Side::Client => ctx.ssl_client_cert(),
        Side::Front => ctx.ssl_front_cert(),
        Side::Server => chain::first(super::bytes_fact(ctx, crate::fact::Fact::BackendChain)?),
    }
}

/// The certificate of `side` as DER and parsed. `None` without TLS, without that certificate,
/// or when the DER is not exactly one certificate.
fn leaf<'c>(ctx: &'c dyn Ctx, side: Side) -> Option<(&'c [u8], X509Certificate<'c>)> {
    parse(source(ctx, side)?)
}

/// `der` parsed as exactly one certificate.
fn parse(der: &[u8]) -> Option<(&[u8], X509Certificate<'_>)> {
    let (rest, cert) = X509Certificate::from_der(der).ok()?;
    rest.is_empty().then_some((der, cert))
}

/// Shared body of the DN fetches: the entry form when an entry is given, else the RFC 2253 form
/// for format `rfc2253`, else the oneline form.
fn dn_sample<'c>(ctx: &'c dyn Ctx, side: Side, issuer: bool, args: &[Arg]) -> Option<Sample<'c>> {
    let (_, cert) = leaf(ctx, side)?;
    let name = if issuer {
        &cert.tbs_certificate.issuer
    } else {
        &cert.tbs_certificate.subject
    };
    dn_text(name, args)
}

/// A name of a certificate as the DN fetches print it: one entry, RFC 2253, or the oneline form.
fn dn_text(name: &X509Name<'_>, args: &[Arg]) -> Option<Sample<'static>> {
    let (entry, occurrence, format) = dn::args(args)?;
    let bytes = if !entry.is_empty() {
        dn::entry(name, entry, occurrence)?
    } else if format == "rfc2253" {
        dn::rfc2253(name)?
    } else if format.is_empty() {
        dn::oneline(name)?
    } else {
        return None;
    };
    Some(Sample::Str(Cow::Owned(bytes)))
}

/// `ssl_c_s_dn([<entry>[,<occ>[,<format>]]])`: the subject DN.
pub(super) fn s_dn<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    dn_sample(ctx, Side::Client, false, args)
}

/// `ssl_c_i_dn([<entry>[,<occ>[,<format>]]])`: the issuer DN.
pub(super) fn i_dn<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    dn_sample(ctx, Side::Client, true, args)
}

/// `ssl_f_s_dn`: the subject DN of the certificate the proxy presents.
pub(super) fn f_s_dn<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    dn_sample(ctx, Side::Front, false, args)
}

/// `ssl_f_i_dn`: the issuer DN of the certificate the proxy presents.
pub(super) fn f_i_dn<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    dn_sample(ctx, Side::Front, true, args)
}

/// `ssl_c_serial`: the serial number as OpenSSL stores the INTEGER (binary, see
/// [`serial_magnitude`]).
pub(super) fn serial<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    serial_of(ctx, Side::Client)
}

/// `ssl_f_serial`: the serial number of the certificate the proxy presents.
pub(super) fn f_serial<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    serial_of(ctx, Side::Front)
}

fn serial_of<'c>(ctx: &'c dyn Ctx, side: Side) -> Option<Sample<'c>> {
    let (_, cert) = leaf(ctx, side)?;
    Some(Sample::Bin(Cow::Owned(serial_magnitude(cert.raw_serial()))))
}

/// The bytes OpenSSL keeps for an INTEGER, which HAProxy prints. A positive value loses its
/// padding zero (`00 80 01` is kept as `80 01`) but a lone `00` stays. A negative value is
/// stored as its magnitude: the two's complement is negated (`80 01` is kept as `7F FF`).
fn serial_magnitude(content: &[u8]) -> Vec<u8> {
    match content.first() {
        Some(first) if first & 0x80 != 0 => {
            let mut magnitude: Vec<u8> = content.iter().map(|b| !b).collect();
            for byte in magnitude.iter_mut().rev() {
                let (sum, carry) = byte.overflowing_add(1);
                *byte = sum;
                if !carry {
                    break;
                }
            }
            let leading_zeros = magnitude.iter().take_while(|&&b| b == 0).count();
            magnitude.drain(..leading_zeros);
            magnitude
        }
        Some(0) if content.len() > 1 => content[1..].to_vec(),
        _ => content.to_vec(),
    }
}

/// `ssl_c_sha1`: the SHA-1 digest of the DER certificate (binary, 20 bytes).
pub(super) fn sha1<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    sha1_of(ctx, Side::Client)
}

/// `ssl_f_sha1`: the SHA-1 digest of the DER of the certificate the proxy presents.
pub(super) fn f_sha1<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    sha1_of(ctx, Side::Front)
}

fn sha1_of<'c>(ctx: &'c dyn Ctx, side: Side) -> Option<Sample<'c>> {
    let (der, _) = leaf(ctx, side)?;
    let digest = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, der);
    Some(Sample::Bin(Cow::Owned(digest.as_ref().to_vec())))
}

/// `ssl_f_der`: the DER of the certificate the proxy presents.
pub(super) fn f_der<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let (der, _) = leaf(ctx, Side::Front)?;
    Some(Sample::Bin(Cow::Borrowed(der)))
}

/// `ssl_c_notbefore`: the start of validity, `YYMMDDhhmmssZ` (see [`asn1_time_text`]).
pub(super) fn notbefore<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    validity(ctx, Side::Client, false)
}

/// `ssl_c_notafter`: the end of validity, `YYMMDDhhmmssZ` (see [`asn1_time_text`]).
pub(super) fn notafter<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    validity(ctx, Side::Client, true)
}

/// `ssl_f_notbefore`: the start of validity of the certificate the proxy presents.
pub(super) fn f_notbefore<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    validity(ctx, Side::Front, false)
}

/// `ssl_f_notafter`: the end of validity of the certificate the proxy presents.
pub(super) fn f_notafter<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    validity(ctx, Side::Front, true)
}

fn validity<'c>(ctx: &'c dyn Ctx, side: Side, after: bool) -> Option<Sample<'c>> {
    let (der, _) = leaf(ctx, side)?;
    let (before_time, after_time) = validity_fields(der)?;
    let time = if after { after_time } else { before_time };
    Some(Sample::Str(Cow::Borrowed(asn1_time_text(time)?)))
}

/// `ssl_c_version`: the X.509 version as HAProxy prints it, the version field plus one (so 1
/// for v1, which has no version field, and 3 for v3).
pub(super) fn version<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    version_of(ctx, Side::Client)
}

/// `ssl_f_version`: the X.509 version of the certificate the proxy presents.
pub(super) fn f_version<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    version_of(ctx, Side::Front)
}

fn version_of<'c>(ctx: &'c dyn Ctx, side: Side) -> Option<Sample<'c>> {
    let (_, cert) = leaf(ctx, side)?;
    Some(Sample::Int(i64::from(cert.tbs_certificate.version.0) + 1))
}

/// `ssl_c_sig_alg`: the signature algorithm's short name (`RSA-SHA256`, `ecdsa-with-SHA256`).
pub(super) fn sig_alg<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    sig_alg_of(ctx, Side::Client)
}

/// `ssl_f_sig_alg`: the signature algorithm of the certificate the proxy presents.
pub(super) fn f_sig_alg<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    sig_alg_of(ctx, Side::Front)
}

fn sig_alg_of<'c>(ctx: &'c dyn Ctx, side: Side) -> Option<Sample<'c>> {
    let (_, cert) = leaf(ctx, side)?;
    let name = algorithm_name(&cert.tbs_certificate.signature.algorithm)?;
    Some(Sample::Str(Cow::Borrowed(name.as_bytes())))
}

/// `ssl_c_key_alg`: the public key algorithm's short name (`rsaEncryption`, `id-ecPublicKey`).
pub(super) fn key_alg<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    key_alg_of(ctx, Side::Client)
}

/// `ssl_f_key_alg`: the public key algorithm of the certificate the proxy presents.
pub(super) fn f_key_alg<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    key_alg_of(ctx, Side::Front)
}

fn key_alg_of<'c>(ctx: &'c dyn Ctx, side: Side) -> Option<Sample<'c>> {
    let (_, cert) = leaf(ctx, side)?;
    let name = algorithm_name(&cert.tbs_certificate.subject_pki.algorithm.algorithm)?;
    Some(Sample::Str(Cow::Borrowed(name.as_bytes())))
}

/// `ssl_c_san`: the subjectAltName entries, comma-separated (see `san.rs`). No sample when the
/// certificate has no SAN extension, or when the extension is duplicated (HAProxy takes the
/// first one; this crate refuses).
pub(super) fn san<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let (_, cert) = leaf(ctx, Side::Client)?;
    let ext = cert.tbs_certificate.subject_alternative_name().ok()??;
    let text = san::join(&ext.value.general_names)?;
    Some(Sample::Str(Cow::Owned(text.into_bytes())))
}

/// `ssl_c_policies([<oid>])`: the OIDs of the certificate policies, comma-separated. With an OID
/// argument only that OID is given, and only when the certificate has it (`smp_fetch_ssl_c_policies`).
/// A duplicated extension is refused, as `ssl_c_san` does.
pub(super) fn policies<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let wanted = match args.first() {
        None => None,
        Some(Arg::Str(s)) => Some(s.as_str()),
        Some(_) => return None,
    };
    let (_, cert) = leaf(ctx, Side::Client)?;
    let ext = cert.tbs_certificate.get_extension_unique(&OID_X509_EXT_CERTIFICATE_POLICIES).ok()??;
    let ParsedExtension::CertificatePolicies(policies) = ext.parsed_extension() else {
        return None;
    };
    let mut ids = policies.iter().map(|p| p.policy_id.to_id_string());
    let text = match wanted {
        None => ids.collect::<Vec<_>>().join(", "),
        Some(oid) => ids.find(|id| id == oid)?,
    };
    (!text.is_empty()).then(|| Sample::Str(Cow::Owned(text.into_bytes())))
}

/// `ssl_c_err`, `ssl_c_ca_err`, `ssl_c_ca_err_depth`: 0 on any TLS connection. HAProxy reports
/// the first verification error, and none can occur here: a failed verification aborts the
/// handshake.
pub(super) fn zero<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_fc().then_some(Sample::Int(0))
}

/// Short name of a signature or key algorithm (`OBJ_nid2sn`). OIDs outside this table have no
/// sample here: OpenSSL knows more of them than are listed, and printing its name for them
/// is not done.
fn algorithm_name(oid: &x509_parser::oid_registry::Oid<'_>) -> Option<&'static str> {
    const NAMES: &[(&str, &str)] = &[
        ("1.2.840.113549.1.1.1", "rsaEncryption"),
        ("1.2.840.113549.1.1.4", "RSA-MD5"),
        ("1.2.840.113549.1.1.5", "RSA-SHA1"),
        ("1.2.840.113549.1.1.10", "RSASSA-PSS"),
        ("1.2.840.113549.1.1.11", "RSA-SHA256"),
        ("1.2.840.113549.1.1.12", "RSA-SHA384"),
        ("1.2.840.113549.1.1.13", "RSA-SHA512"),
        ("1.2.840.113549.1.1.14", "RSA-SHA224"),
        ("1.2.840.10040.4.1", "DSA"),
        ("1.2.840.10040.4.3", "DSA-SHA1"),
        ("2.16.840.1.101.3.4.3.2", "dsa_with_SHA256"),
        ("1.2.840.10045.2.1", "id-ecPublicKey"),
        ("1.2.840.10045.4.1", "ecdsa-with-SHA1"),
        ("1.2.840.10045.4.3.1", "ecdsa-with-SHA224"),
        ("1.2.840.10045.4.3.2", "ecdsa-with-SHA256"),
        ("1.2.840.10045.4.3.3", "ecdsa-with-SHA384"),
        ("1.2.840.10045.4.3.4", "ecdsa-with-SHA512"),
        ("2.16.840.1.101.3.4.3.9", "id-ecdsa-with-sha3-224"),
        ("2.16.840.1.101.3.4.3.10", "id-ecdsa-with-sha3-256"),
        ("2.16.840.1.101.3.4.3.11", "id-ecdsa-with-sha3-384"),
        ("2.16.840.1.101.3.4.3.12", "id-ecdsa-with-sha3-512"),
        ("1.3.101.110", "X25519"),
        ("1.3.101.111", "X448"),
        ("1.3.101.112", "ED25519"),
        ("1.3.101.113", "ED448"),
    ];
    let id = oid.to_id_string();
    NAMES
        .iter()
        .find(|(dotted, _)| *dotted == id)
        .map(|(_, name)| *name)
}

/// One DER element: its tag, its content and the bytes after it. Multi-byte tags, indefinite
/// lengths and lengths wider than four bytes are refused.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// A DER element as `(tag, content)`.
type Element<'a> = (u8, &'a [u8]);

/// The raw notBefore and notAfter elements, read from the DER, because the parser's date type
/// forgets which string form the certificate used.
fn validity_fields(der: &[u8]) -> Option<(Element<'_>, Element<'_>)> {
    const SEQUENCE: u8 = 0x30;
    let (tag, cert_body, _) = tlv(der)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, tbs, _) = tlv(cert_body)?;
    if tag != SEQUENCE {
        return None;
    }
    let mut rest = tbs;
    let (tag, _, after_first) = tlv(rest)?;
    if tag == 0xa0 {
        // [0] EXPLICIT version: present in v2 and v3 certificates only.
        rest = after_first;
    }
    // serialNumber, signature and issuer come before the validity.
    for _ in 0..3 {
        let (_, _, after) = tlv(rest)?;
        rest = after;
    }
    let (tag, validity, _) = tlv(rest)?;
    if tag != SEQUENCE {
        return None;
    }
    let (before_tag, before, after) = tlv(validity)?;
    let (after_tag, after_time, _) = tlv(after)?;
    Some(((before_tag, before), (after_tag, after_time)))
}

/// HAProxy's text for an ASN.1 time (`ssl_sock_get_time`): a UTCTime is copied as it is, unless
/// its year starts with a digit of 5 or more; a GeneralizedTime starting with `20` loses that
/// century prefix, so `20500421185942Z` becomes `500421185942Z`. Anything else gives no sample.
fn asn1_time_text((tag, content): (u8, &[u8])) -> Option<&[u8]> {
    match tag {
        0x18 => (content.len() >= 12 && content.starts_with(b"20")).then(|| &content[2..]),
        0x17 => (content.len() >= 10 && content[0] < b'5').then_some(content),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_reads_short_and_long_lengths_and_refuses_the_rest() {
        assert_eq!(
            tlv(&[0x02, 0x01, 0x05, 0xff]),
            Some((0x02, &[0x05][..], &[0xff][..]))
        );
        assert_eq!(
            tlv(&[0x04, 0x81, 0x02, 0xaa, 0xbb]),
            Some((0x04, &[0xaa, 0xbb][..], &[][..]))
        );
        assert_eq!(tlv(&[0x30, 0x80]), None, "indefinite length");
        assert_eq!(
            tlv(&[0x04, 0x05, 0x00]),
            None,
            "content shorter than the length"
        );
        assert_eq!(tlv(&[0x1f, 0x01, 0x00]), None, "multi-byte tag");
        assert_eq!(tlv(&[0x04, 0x85, 1, 2, 3, 4, 5]), None, "five length bytes");
        assert_eq!(tlv(&[]), None);
    }

    #[test]
    fn asn1_time_follows_haproxy_for_both_string_forms() {
        assert_eq!(
            asn1_time_text((0x17, b"260102030405Z")),
            Some(&b"260102030405Z"[..])
        );
        assert_eq!(
            asn1_time_text((0x17, b"500101000000Z")),
            None,
            "UTCTime year 50 or later"
        );
        assert_eq!(
            asn1_time_text((0x17, b"2601020304")),
            Some(&b"2601020304"[..]),
            "ten bytes suffice"
        );
        assert_eq!(
            asn1_time_text((0x17, b"26010203Z")),
            None,
            "nine bytes: too short"
        );
        assert_eq!(
            asn1_time_text((0x18, b"20500421185942Z")),
            Some(&b"500421185942Z"[..])
        );
        assert_eq!(
            asn1_time_text((0x18, b"19500421185942Z")),
            None,
            "not a 20xx time"
        );
        assert_eq!(asn1_time_text((0x18, b"2050042118Z")), None, "too short");
        assert_eq!(asn1_time_text((0x04, b"260102030405Z")), None, "not a time");
    }

    #[test]
    fn serial_bytes_follow_openssl_integer_storage() {
        // Vectors checked with OpenSSL 3.6 (ASN1_INTEGER data read by HAProxy's ssl_c_serial).
        assert_eq!(serial_magnitude(&[0x00, 0x80, 0x01]), vec![0x80, 0x01]);
        assert_eq!(serial_magnitude(&[0x80, 0x01]), vec![0x7f, 0xff]);
        assert_eq!(serial_magnitude(&[0x80]), vec![0x80]);
        assert_eq!(serial_magnitude(&[0xff]), vec![0x01]);
        assert_eq!(serial_magnitude(&[0xff, 0x00]), vec![0x01, 0x00]);
        assert_eq!(serial_magnitude(&[0x00]), vec![0x00]);
        assert_eq!(serial_magnitude(&[0x02]), vec![0x02]);
        assert_eq!(serial_magnitude(&[0x01, 0x02]), vec![0x01, 0x02]);
    }

    #[test]
    fn algorithm_names_are_openssl_short_names() {
        let rsa_sha256 =
            x509_parser::oid_registry::Oid::from(&[1, 2, 840, 113549, 1, 1, 11]).unwrap();
        assert_eq!(algorithm_name(&rsa_sha256), Some("RSA-SHA256"));
        let unknown = x509_parser::oid_registry::Oid::from(&[1, 2, 3, 4, 5, 6, 7, 8, 9]).unwrap();
        assert_eq!(algorithm_name(&unknown), None);
    }
}
