//! Client certificate fetches (`ssl_c_*`, HAProxy 7.3.4) on real DER certificates.
//!
//! Three sources of certificates, and of expected strings:
//! - `fixtures/haproxy-client1.der` is the certificate of HAProxy's regtest
//!   (`reg-tests/ssl/ssl_client_samples.vtci`), and the expected values are the regtest's.
//! - `fixtures/openssl-*.der` were made with OpenSSL 3.6 (`openssl req -x509`) for shapes rcgen
//!   cannot make: a repeated CN, a multi-valued RDN, a UPN otherName. Their expected strings
//!   are what OpenSSL's `X509_NAME_print_ex` and `GENERAL_NAME_print` print, read from a C
//!   harness linked against the same libcrypto.
//! - The rest are issued by rcgen with fixed subject, serial and validity. Their expected strings
//!   were derived from HAProxy's source and then checked against the same OpenSSL harness.

use crate::fetch_common;

use std::fmt::Write as _;

use proptest::prelude::*;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, DnValue, Issuer, KeyPair, SanType, SerialNumber,
};
use ring::digest;
use time::{Date, Month, OffsetDateTime, Time};

use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fetch::{ArgError, check_args};
use uniproxy_acl::sample::{Arg, Sample};

use fetch_common::{def, i, int, run, s};

const HAPROXY_CLIENT1: &[u8] = include_bytes!("fixtures/haproxy-client1.der");
const OPENSSL_SUBJECT: &[u8] = include_bytes!("fixtures/openssl-subject.der");
const OPENSSL_SAN: &[u8] = include_bytes!("fixtures/openssl-san.der");

/// The string fetches of this batch that depend on the certificate.
const CERT_FETCHES: &[&str] = &[
    "ssl_c_s_dn",
    "ssl_c_i_dn",
    "ssl_c_serial",
    "ssl_c_sha1",
    "ssl_c_notbefore",
    "ssl_c_notafter",
    "ssl_c_version",
    "ssl_c_sig_alg",
    "ssl_c_key_alg",
    "ssl_c_san",
];

/// The fetches that answer 0 on any TLS connection.
const VERIFY_FETCHES: &[&str] = &["ssl_c_err", "ssl_c_ca_err", "ssl_c_ca_err_depth"];

fn tls_with(der: &[u8]) -> TestCtx {
    TestCtx {
        ssl: true,
        client_cert: Some(der.to_vec()),
        ..TestCtx::default()
    }
}

/// The bytes of a string or binary sample.
fn bytes(sample: Option<Sample<'_>>) -> Option<Vec<u8>> {
    match sample? {
        Sample::Str(c) | Sample::Bin(c) => Some(c.into_owned()),
        other => panic!("expected a string or binary sample, got {other:?}"),
    }
}

fn text(sample: Option<Sample<'_>>) -> Option<String> {
    bytes(sample).map(|b| String::from_utf8(b).expect("UTF-8 text"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02X}");
        out
    })
}

fn s_dn(c: &TestCtx, args: &[Arg]) -> Option<String> {
    text(run("ssl_c_s_dn", c, args))
}

fn i_dn(c: &TestCtx, args: &[Arg]) -> Option<String> {
    text(run("ssl_c_i_dn", c, args))
}

fn utc(y: i32, month: Month, d: u8, hh: u8, mm: u8, ss: u8) -> OffsetDateTime {
    OffsetDateTime::new_utc(
        Date::from_calendar_date(y, month, d).expect("date"),
        Time::from_hms(hh, mm, ss).expect("time"),
    )
}

fn subject(attrs: &[(DnType, &str)]) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    for (ty, value) in attrs {
        dn.push(ty.clone(), *value);
    }
    dn
}

/// The test CA's subject: the issuer of the rcgen certificates.
fn ca_dn() -> DistinguishedName {
    subject(&[
        (DnType::CountryName, "FR"),
        (DnType::StateOrProvinceName, "Some-State"),
        (DnType::OrganizationName, "HAProxy Technologies"),
        (DnType::CommonName, "HAProxy Technologies CA Test"),
    ])
}

/// A certificate issued by the test CA with the given subject and SANs. Validity is fixed:
/// 2026-01-02 03:04:05 UTC to 2050-04-21 18:59:42 UTC, so notBefore is a UTCTime and notAfter
/// a GeneralizedTime.
fn leaf(subject: DistinguishedName, sans: Vec<SanType>, serial: &[u8]) -> Vec<u8> {
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = ca_dn();
    let ca = Issuer::new(ca_params, KeyPair::generate().expect("CA key"));
    let mut params = CertificateParams::default();
    params.distinguished_name = subject;
    params.subject_alt_names = sans;
    params.serial_number = Some(SerialNumber::from_slice(serial));
    params.not_before = utc(2026, Month::January, 2, 3, 4, 5);
    params.not_after = utc(2050, Month::April, 21, 18, 59, 42);
    let key = KeyPair::generate().expect("leaf key");
    params.signed_by(&key, &ca).expect("issue").der().to_vec()
}

// --- HAProxy's regtest certificate ---------------------------------------------------------

#[test]
fn haproxy_regtest_certificate_gives_the_regtest_values() {
    // ssl_client_samples.vtci, client c1: the header each fetch fills in the regtest.
    let c = tls_with(HAPROXY_CLIENT1);
    assert_eq!(
        hex(&bytes(run("ssl_c_sha1", &c, &[])).expect("sha1")),
        "D9C3BAE37EA5A7EDB7B3C9BDD4DCB2FE58A412E4"
    );
    assert_eq!(
        text(run("ssl_c_notafter", &c, &[])).as_deref(),
        Some("500421185942Z")
    );
    assert_eq!(
        text(run("ssl_c_notbefore", &c, &[])).as_deref(),
        Some("200428185942Z")
    );
    assert_eq!(
        text(run("ssl_c_sig_alg", &c, &[])).as_deref(),
        Some("RSA-SHA256")
    );
    assert_eq!(
        i_dn(&c, &[]).as_deref(),
        Some(
            "/C=FR/ST=Some-State/O=HAProxy Technologies/CN=HAProxy Technologies CA Test Client Auth"
        )
    );
    assert_eq!(
        s_dn(&c, &[]).as_deref(),
        Some("/C=FR/O=HAProxy Technologies Test/CN=client1")
    );
    assert_eq!(
        hex(&bytes(run("ssl_c_serial", &c, &[])).expect("serial")),
        "02"
    );
    assert_eq!(
        text(run("ssl_c_key_alg", &c, &[])).as_deref(),
        Some("rsaEncryption")
    );
    // No version field: v1, which HAProxy prints as 1.
    assert_eq!(int(run("ssl_c_version", &c, &[])), Some(1));
    assert!(
        run("ssl_c_san", &c, &[]).is_none(),
        "client1 has no subjectAltName"
    );
    for name in VERIFY_FETCHES {
        assert_eq!(int(run(name, &c, &[])), Some(0), "{name}");
    }
}

// --- OpenSSL fixtures ----------------------------------------------------------------------

/// Subject of `openssl-subject.der`: `/C=FR/O=Ünï Org/CN=first/OU=a\/b/CN=second` and then the
/// multi-valued RDN `CN=x\+y+OU=p\,q`, all in DER order.
const SUBJECT_ONELINE: &str = "/C=FR/O=Ünï Org/CN=first/OU=a/b/CN=second/CN=x+y/OU=p,q";
/// The same name in RFC 2253: the RDNs and the attributes of the multi-valued RDN are reversed.
const SUBJECT_RFC2253: &str = r"OU=p\,q+CN=x\+y,CN=second,OU=a/b,CN=first,O=\C3\9Cn\C3\AF Org,C=FR";

#[test]
fn oneline_keeps_values_raw_in_der_order() {
    let c = tls_with(OPENSSL_SUBJECT);
    assert_eq!(s_dn(&c, &[]).as_deref(), Some(SUBJECT_ONELINE));
    // Self-signed: the issuer is the same name.
    assert_eq!(i_dn(&c, &[]).as_deref(), Some(SUBJECT_ONELINE));
}

#[test]
fn rfc2253_format_escapes_and_reverses() {
    let c = tls_with(OPENSSL_SUBJECT);
    assert_eq!(
        s_dn(&c, &[s(""), i(0), s("rfc2253")]).as_deref(),
        Some(SUBJECT_RFC2253)
    );
    assert_eq!(
        s_dn(&c, &[s(""), i(1), s("rfc2253")]).as_deref(),
        Some(SUBJECT_RFC2253)
    );
    assert_eq!(
        s_dn(&c, &[s(""), i(0), s("")]).as_deref(),
        Some(SUBJECT_ONELINE)
    );
    assert_eq!(s_dn(&c, &[s(""), i(0), s("other")]), None, "unknown format");
}

#[test]
fn entry_selects_the_nth_occurrence_from_either_end() {
    // Attributes in DER order: C, O, CN=first, OU=a/b, CN=second, CN=x+y, OU=p,q.
    let c = tls_with(OPENSSL_SUBJECT);
    let cn = |occ: i64| s_dn(&c, &[s("CN"), i(occ)]);
    assert_eq!(cn(1).as_deref(), Some("first"));
    assert_eq!(cn(2).as_deref(), Some("second"));
    assert_eq!(cn(3).as_deref(), Some("x+y"));
    assert_eq!(cn(-1).as_deref(), Some("x+y"));
    assert_eq!(cn(-3).as_deref(), Some("first"));
    assert_eq!(cn(4), None, "only three CN");
    assert_eq!(cn(-4), None);
    assert_eq!(cn(0), None, "occurrence 0 matches nothing");
    assert_eq!(
        s_dn(&c, &[s("cn")]).as_deref(),
        Some("first"),
        "names are case-insensitive"
    );
    assert_eq!(
        s_dn(&c, &[s("OU")]).as_deref(),
        Some("a/b"),
        "values keep their slash"
    );
    assert_eq!(s_dn(&c, &[s("OU"), i(-1)]).as_deref(), Some("p,q"));
    assert_eq!(s_dn(&c, &[s("DC")]), None);
    assert_eq!(
        s_dn(&c, &[s("CN"), i(1), s("rfc2253")]).as_deref(),
        Some("first"),
        "an entry wins over the format, and the value is not escaped"
    );
}

#[test]
fn an_entry_with_an_empty_name_is_the_format_form() {
    // ssl_c_s_dn(,0,rfc2253): the format alone, the occurrence is ignored.
    let c = tls_with(OPENSSL_SUBJECT);
    assert_eq!(
        s_dn(&c, &[s(""), i(0), s("rfc2253")]).as_deref(),
        Some(SUBJECT_RFC2253)
    );
}

#[test]
fn san_of_the_openssl_certificate_is_openssl_text() {
    // OpenSSL 3.6 GENERAL_NAME_print: every kind of name in one certificate.
    let c = tls_with(OPENSSL_SAN);
    assert_eq!(
        text(run("ssl_c_san", &c, &[])).as_deref(),
        Some(
            "DNS:www.example.com, email:user@example.com, URI:https://example.com/x?a=b, \
             IP Address:10.1.2.3, IP Address:2001:DB8:0:0:0:0:0:1, Registered ID:1.2.3.4, \
             DirName:C = FR, O = Foo Bar, CN = dir cn, othername:UPN:user@example.com, \
             othername:<unsupported>"
        )
    );
}

// --- rcgen certificates -----------------------------------------------------------------------

#[test]
fn subject_and_issuer_in_both_formats_with_escaping() {
    // `/`, `,`, `+`, `=` and the other RFC 2253 specials in a value.
    let der = leaf(
        subject(&[
            (DnType::CountryName, "FR"),
            (DnType::OrganizationName, "HAProxy Technologies Test"),
            (DnType::CommonName, "a,b+c=d/e;f <g>\"h\"#"),
        ]),
        vec![],
        &[0x01],
    );
    let c = tls_with(&der);
    // ONELINE is raw: no escaping, `=` and `/` and `,` included.
    assert_eq!(
        s_dn(&c, &[]).as_deref(),
        Some("/C=FR/O=HAProxy Technologies Test/CN=a,b+c=d/e;f <g>\"h\"#")
    );
    assert_eq!(
        s_dn(&c, &[s(""), i(0), s("rfc2253")]).as_deref(),
        Some(r##"CN=a\,b\+c=d/e\;f \<g\>\"h\"#,O=HAProxy Technologies Test,C=FR"##)
    );
    assert_eq!(
        s_dn(&c, &[s("CN")]).as_deref(),
        Some("a,b+c=d/e;f <g>\"h\"#")
    );
    assert_eq!(
        i_dn(&c, &[]).as_deref(),
        Some("/C=FR/ST=Some-State/O=HAProxy Technologies/CN=HAProxy Technologies CA Test")
    );
    assert_eq!(
        i_dn(&c, &[s(""), i(0), s("rfc2253")]).as_deref(),
        Some("CN=HAProxy Technologies CA Test,O=HAProxy Technologies,ST=Some-State,C=FR")
    );
}

#[test]
fn non_ascii_utf8_is_raw_in_oneline_and_hex_in_rfc2253() {
    let der = leaf(
        subject(&[
            (DnType::CountryName, "FR"),
            (DnType::OrganizationName, "HAProxy Technologies Test"),
            (DnType::CommonName, "José 中"),
        ]),
        vec![],
        &[0x01],
    );
    let c = tls_with(&der);
    assert_eq!(
        bytes(run("ssl_c_s_dn", &c, &[])).as_deref(),
        Some("/C=FR/O=HAProxy Technologies Test/CN=José 中".as_bytes())
    );
    assert_eq!(
        s_dn(&c, &[s(""), i(0), s("rfc2253")]).as_deref(),
        Some(r"CN=Jos\C3\A9 \E4\B8\AD,O=HAProxy Technologies Test,C=FR")
    );
    assert_eq!(s_dn(&c, &[s("CN")]).as_deref(), Some("José 中"));
}

#[test]
fn validity_is_the_raw_asn1_text_with_the_century_dropped_for_generalized_time() {
    let der = leaf(subject(&[(DnType::CommonName, "dates")]), vec![], &[0x01]);
    let c = tls_with(&der);
    // notBefore 2026 is a UTCTime, copied as it is. notAfter 2050 is a GeneralizedTime
    // "20500421185942Z": HAProxy drops the leading "20".
    assert_eq!(
        text(run("ssl_c_notbefore", &c, &[])).as_deref(),
        Some("260102030405Z")
    );
    assert_eq!(
        text(run("ssl_c_notafter", &c, &[])).as_deref(),
        Some("500421185942Z")
    );
}

#[test]
fn attribute_without_a_short_name_is_dotted_and_dumped_in_rfc2253() {
    // OpenSSL 3.6 for this name: ONELINE `/C=FR/1.2.3.4.5=x/y,z/CN=cn`, RFC 2253
    // `CN=cn,1.2.3.4.5=#0C05782F792C7A,C=FR` (the value is its UTF8String DER, uppercase hex).
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CountryName, "FR");
    dn.push(
        DnType::CustomDnType(vec![1, 2, 3, 4, 5]),
        DnValue::Utf8String("x/y,z".into()),
    );
    dn.push(DnType::CommonName, "cn");
    let der = leaf(dn, vec![], &[0x01]);
    let c = tls_with(&der);
    assert_eq!(
        s_dn(&c, &[]).as_deref(),
        Some("/C=FR/1.2.3.4.5=x/y,z/CN=cn")
    );
    assert_eq!(
        s_dn(&c, &[s(""), i(0), s("rfc2253")]).as_deref(),
        Some("CN=cn,1.2.3.4.5=#0C05782F792C7A,C=FR")
    );
}

#[test]
fn serial_is_the_integer_content_and_sha1_is_the_digest_of_the_der() {
    // rcgen writes the serial bytes unchanged, so the INTEGER content is 80 01 (a negative value
    // in DER; OpenSSL prints the same octets).
    let der = leaf(
        subject(&[(DnType::CommonName, "serial")]),
        vec![],
        &[0x80, 0x01],
    );
    let c = tls_with(&der);
    assert_eq!(
        hex(&bytes(run("ssl_c_serial", &c, &[])).expect("serial")),
        "8001"
    );
    let expected = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &der);
    assert_eq!(
        bytes(run("ssl_c_sha1", &c, &[])).as_deref(),
        Some(expected.as_ref())
    );
}

#[test]
fn version_and_algorithm_names_of_an_rcgen_certificate() {
    let der = leaf(subject(&[(DnType::CommonName, "algs")]), vec![], &[0x01]);
    let c = tls_with(&der);
    assert_eq!(int(run("ssl_c_version", &c, &[])), Some(3));
    assert_eq!(
        text(run("ssl_c_sig_alg", &c, &[])).as_deref(),
        Some("ecdsa-with-SHA256")
    );
    assert_eq!(
        text(run("ssl_c_key_alg", &c, &[])).as_deref(),
        Some("id-ecPublicKey")
    );
}

#[test]
fn san_kinds_that_rcgen_can_make() {
    let sans = vec![
        SanType::DnsName("www.example.com".try_into().expect("dns")),
        SanType::Rfc822Name("user@example.com".try_into().expect("mail")),
        SanType::URI("https://example.com/x".try_into().expect("uri")),
        SanType::IpAddress("10.1.2.3".parse().expect("ipv4")),
        SanType::IpAddress("2001:db8::1".parse().expect("ipv6")),
    ];
    let der = leaf(subject(&[(DnType::CommonName, "san")]), sans, &[0x01]);
    let c = tls_with(&der);
    assert_eq!(
        text(run("ssl_c_san", &c, &[])).as_deref(),
        Some(
            "DNS:www.example.com, email:user@example.com, URI:https://example.com/x, \
             IP Address:10.1.2.3, IP Address:2001:DB8:0:0:0:0:0:1"
        )
    );
}

// --- No certificate, malformed certificates, arguments -----------------------------------

#[test]
fn without_a_client_certificate_only_the_verify_fetches_answer() {
    let plain = TestCtx::get("/");
    let tls_no_cert = TestCtx {
        ssl: true,
        ..TestCtx::default()
    };
    for name in CERT_FETCHES {
        assert!(run(name, &plain, &[]).is_none(), "{name} without TLS");
        assert!(
            run(name, &tls_no_cert, &[]).is_none(),
            "{name} without a certificate"
        );
    }
    for name in VERIFY_FETCHES {
        assert!(run(name, &plain, &[]).is_none(), "{name} without TLS");
        assert_eq!(
            int(run(name, &tls_no_cert, &[])),
            Some(0),
            "{name} on TLS without a certificate"
        );
    }
}

#[test]
fn malformed_der_gives_no_sample_and_no_panic() {
    let good = HAPROXY_CLIENT1;
    let mut trailing = good.to_vec();
    trailing.push(0);
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x30],
        good[..good.len() - 1].to_vec(),
        good[..100].to_vec(),
        trailing,
        b"\x30\x80junk".to_vec(),
        vec![0xff; 64],
    ];
    for der in &cases {
        let c = tls_with(der);
        for name in CERT_FETCHES {
            assert!(
                run(name, &c, &[]).is_none(),
                "{name} on {} bytes",
                der.len()
            );
        }
    }
}

#[test]
fn dn_fetch_arguments_are_checked_at_load() {
    let dn = def("ssl_c_s_dn");
    assert!(check_args(dn, &[]).is_ok());
    assert!(check_args(dn, &[s("CN"), i(2), s("rfc2253")]).is_ok());
    assert!(check_args(dn, &[s(""), i(0), s("")]).is_ok());
    assert!(matches!(
        check_args(dn, &[s("CN"), i(1), s("other")]),
        Err(ArgError::Invalid { index: 3, .. })
    ));
    assert!(matches!(
        check_args(dn, &[s("CN"), s("2")]),
        Err(ArgError::Type { index: 2, .. })
    ));
    assert!(matches!(
        check_args(dn, &[s("a"), i(1), s(""), s("x")]),
        Err(ArgError::Count { got: 4, .. })
    ));
    assert!(check_args(def("ssl_c_serial"), &[]).is_ok());
    assert!(check_args(def("ssl_c_serial"), &[s("x")]).is_err());
}

// --- Robustness ----------------------------------------------------------------------------

fn arg() -> impl Strategy<Value = Arg> {
    prop_oneof![
        any::<i64>().prop_map(Arg::Int),
        "[ -~]{0,8}".prop_map(Arg::Str),
        Just(Arg::Str("CN".into())),
        Just(Arg::Str("rfc2253".into())),
    ]
}

fn base_certificate() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(HAPROXY_CLIENT1.to_vec()),
        Just(OPENSSL_SUBJECT.to_vec()),
        Just(OPENSSL_SAN.to_vec()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Random bytes as the client certificate: no fetch panics, with any arguments.
    #[test]
    fn every_cert_fetch_survives_random_bytes(
        der in prop::collection::vec(any::<u8>(), 0..1024),
        args in prop::collection::vec(arg(), 0..4),
    ) {
        let c = tls_with(&der);
        for name in CERT_FETCHES.iter().chain(VERIFY_FETCHES) {
            let _ = run(name, &c, &args);
            let _ = check_args(def(name), &args);
        }
    }

    /// Real certificates with bytes changed and cut: no fetch panics.
    #[test]
    fn every_cert_fetch_survives_mutated_certificates(
        base in base_certificate(),
        edits in prop::collection::vec((any::<usize>(), any::<u8>()), 0..8),
        cut in any::<usize>(),
        args in prop::collection::vec(arg(), 0..4),
    ) {
        let mut der = base;
        for (at, byte) in edits {
            let index = at % der.len();
            der[index] = byte;
        }
        der.truncate(cut % (der.len() + 1));
        let c = tls_with(&der);
        for name in CERT_FETCHES.iter().chain(VERIFY_FETCHES) {
            let _ = run(name, &c, &args);
        }
    }
}
