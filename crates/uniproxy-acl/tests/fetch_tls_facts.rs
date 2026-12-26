//! TLS facts of the front and back connection, and the ClientHello and response-buffer fetches
//! that read raw bytes (HAProxy 7.3.4 `ssl_f_*`, `ssl_c_policies`, `ssl_fc_curve`, `req.ssl_*`).
//!
//! Each expected value is HAProxy's for the same input. A test that needs a certificate with
//! a policies extension makes one with rcgen; the others use HAProxy's regtest certificate.

use crate::fetch_common;
use crate::tls_common::{client_hello_body, extensions_block, handshake_record, sni_extension};

use rcgen::{CertificateParams, CustomExtension, KeyPair};
use uniproxy_acl::ctx::{BackConn, Ctx, TestCtx, TlsSession};
use uniproxy_acl::fetch;
use uniproxy_acl::sample::{Arg, Sample};

use fetch_common::{boolean, int, run, s, text};


const HAPROXY_CLIENT1: &[u8] = include_bytes!("fixtures/haproxy-client1.der");

fn session() -> TlsSession {
    TlsSession { protocol: "TLSv1.3", cipher: Some("TLS_AES_128_GCM_SHA256"), key_bits: Some(128), resumed: false, curve: None }
}

fn on(curve: &'static str) -> TlsSession {
    TlsSession { curve: Some(curve), ..session() }
}

fn backend(tls: Option<TlsSession>) -> BackConn {
    BackConn {
        server_addr: "198.51.100.7:443".parse().ok(),
        local_addr: None,
        server_id: 1,
        up: true,
        initial_weight: 1,
        weight: 1,
        reused: false,
        http2_streams: None,
        tls,
    }
}

// --- ssl_c_policies -----------------------------------------------------------------------

/// DER TLV with a short length (every element here is under 128 bytes).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    assert!(content.len() < 128);
    let mut out = vec![tag, content.len() as u8];
    out.extend_from_slice(content);
    out
}

/// DER of an OBJECT IDENTIFIER whose arcs are small (each below 128, the first two as X.690 says).
fn oid(arcs: &[u8]) -> Vec<u8> {
    let mut content = vec![arcs[0] * 40 + arcs[1]];
    content.extend_from_slice(&arcs[2..]);
    tlv(0x06, &content)
}

/// A self-signed certificate whose certificatePolicies extension lists `policies`.
fn with_policies(policies: &[&[u8]]) -> Vec<u8> {
    let infos: Vec<u8> = policies.iter().flat_map(|arcs| tlv(0x30, &oid(arcs))).collect();
    let extension = CustomExtension::from_oid_content(&[2, 5, 29, 32], tlv(0x30, &infos));
    let mut params = CertificateParams::new(vec!["policy.test".to_string()]).expect("params");
    params.custom_extensions = vec![extension];
    let key = KeyPair::generate().expect("key");
    params.self_signed(&key).expect("certificate").der().to_vec()
}

fn tls_with_client_cert(der: Vec<u8>) -> TestCtx {
    TestCtx { ssl: true, client_cert: Some(der), ..TestCtx::default() }
}

#[test]
fn policies_list_every_oid_or_the_one_asked_for() {
    let c = tls_with_client_cert(with_policies(&[&[1, 2, 3, 4], &[1, 2, 3, 5]]));
    assert_eq!(text(run("ssl_c_policies", &c, &[])).as_deref(), Some("1.2.3.4, 1.2.3.5"));
    assert_eq!(text(run("ssl_c_policies", &c, &[s("1.2.3.5")])).as_deref(), Some("1.2.3.5"));
    assert!(run("ssl_c_policies", &c, &[s("1.2.3.9")]).is_none(), "an OID the certificate lacks");
}

#[test]
fn a_certificate_without_policies_or_a_client_without_one_gives_no_sample() {
    let c = tls_with_client_cert(with_policies(&[]));
    assert!(run("ssl_c_policies", &c, &[]).is_none(), "an empty policy list is no sample");
    let plain = tls_with_client_cert(HAPROXY_CLIENT1.to_vec());
    assert!(run("ssl_c_policies", &plain, &[]).is_none(), "the regtest certificate has none");
    assert!(run("ssl_c_policies", &TestCtx::default(), &[]).is_none());
    assert!(run("ssl_c_policies", &c, &[Arg::Int(1)]).is_none(), "an integer is not an OID");
}

// --- ssl_f_*: the certificate the proxy presents -------------------------------------------

/// A TLS context whose front certificate is the regtest certificate, and which has no client
/// certificate: only the `ssl_f_*` fetches can answer.
fn front_only() -> TestCtx {
    TestCtx { ssl: true, front_cert: Some(HAPROXY_CLIENT1.to_vec()), ..TestCtx::default() }
}

#[test]
fn front_certificate_fields_are_those_of_the_client_fields_for_the_same_der() {
    let f = front_only();
    let c = tls_with_client_cert(HAPROXY_CLIENT1.to_vec());
    assert_eq!(raw(run("ssl_f_sha1", &f, &[])), raw(run("ssl_c_sha1", &c, &[])));
    assert_eq!(raw(run("ssl_f_serial", &f, &[])), raw(run("ssl_c_serial", &c, &[])));
    assert_eq!(text(run("ssl_f_s_dn", &f, &[])), text(run("ssl_c_s_dn", &c, &[])));
    assert_eq!(text(run("ssl_f_i_dn", &f, &[s("CN"), Arg::Int(1)])), text(run("ssl_c_i_dn", &c, &[s("CN"), Arg::Int(1)])));
    assert_eq!(text(run("ssl_f_notafter", &f, &[])).as_deref(), Some("500421185942Z"));
    assert_eq!(text(run("ssl_f_notbefore", &f, &[])).as_deref(), Some("200428185942Z"));
    assert_eq!(text(run("ssl_f_sig_alg", &f, &[])).as_deref(), Some("RSA-SHA256"));
    assert_eq!(int(run("ssl_f_version", &f, &[])), int(run("ssl_c_version", &c, &[])));
    assert_eq!(text(run("ssl_f_key_alg", &f, &[])), text(run("ssl_c_key_alg", &c, &[])));
    assert_eq!(raw(run("ssl_f_der", &f, &[])).as_deref(), Some(HAPROXY_CLIENT1));
}

#[test]
fn front_fields_do_not_read_the_client_certificate_and_the_reverse() {
    let both = TestCtx { ssl: true, front_cert: Some(HAPROXY_CLIENT1.to_vec()), client_cert: None, ..TestCtx::default() };
    assert!(run("ssl_c_s_dn", &both, &[]).is_none(), "no client certificate");
    assert!(run("ssl_f_s_dn", &both, &[]).is_some());
    let client_only = tls_with_client_cert(HAPROXY_CLIENT1.to_vec());
    assert!(run("ssl_f_sha1", &client_only, &[]).is_none(), "no front certificate");
    assert!(run("ssl_f_der", &TestCtx::default(), &[]).is_none(), "plain connection");
}

#[test]
fn a_front_certificate_that_is_not_one_der_certificate_gives_no_sample() {
    let mut trailing = HAPROXY_CLIENT1.to_vec();
    trailing.push(0);
    for der in [trailing, vec![0x30, 0x03, 0x02], Vec::new()] {
        let c = TestCtx { ssl: true, front_cert: Some(der), ..TestCtx::default() };
        assert!(run("ssl_f_der", &c, &[]).is_none());
        assert!(run("ssl_f_version", &c, &[]).is_none());
        assert!(run("ssl_f_notafter", &c, &[]).is_none());
    }
}

// --- ssl_fc_curve / ssl_bc_curve ---------------------------------------------------------

#[test]
fn front_curve_is_the_group_name_of_openssl_3_2() {
    for (rustls_name, openssl) in [("X25519", "x25519"), ("P-256", "secp256r1"), ("P-384", "secp384r1")] {
        let c = TestCtx { ssl: true, tls_session: Some(on(rustls_name)), ..TestCtx::default() };
        assert_eq!(text(run("ssl_fc_curve", &c, &[])).as_deref(), Some(openssl));
    }
    let unknown = TestCtx { ssl: true, tls_session: Some(on("X448")), ..TestCtx::default() };
    assert!(run("ssl_fc_curve", &unknown, &[]).is_none(), "a group the TLS layer does not use");
    let resumed = TestCtx { ssl: true, tls_session: Some(session()), ..TestCtx::default() };
    assert!(run("ssl_fc_curve", &resumed, &[]).is_none(), "no group on a resumed session");
    assert!(run("ssl_fc_curve", &TestCtx::default(), &[]).is_none());
}

#[test]
fn backend_curve_needs_a_backend_tls_session() {
    let tls = TestCtx { backend: Some(backend(Some(on("P-256")))), ..TestCtx::default() };
    assert_eq!(text(run("ssl_bc_curve", &tls, &[])).as_deref(), Some("secp256r1"));
    let plain = TestCtx { backend: Some(backend(None)), ..TestCtx::default() };
    assert!(run("ssl_bc_curve", &plain, &[]).is_none(), "a plain backend has no TLS session");
    assert!(run("ssl_bc_curve", &TestCtx::default(), &[]).is_none(), "no backend answered");
}

// --- errors and early data ----------------------------------------------------------------

#[test]
fn tls_connections_report_no_error_and_no_early_data() {
    let c = TestCtx { ssl: true, tls_session: Some(session()), ..TestCtx::default() };
    assert_eq!(int(run("ssl_fc_err", &c, &[])), Some(0));
    assert_eq!(boolean(run("ssl_fc_early_rcvd", &c, &[])), Some(false));
    assert!(run("ssl_fc_err_str", &c, &[]).is_none(), "HAProxy gives a string only for a non-zero code");
    let plain = TestCtx::default();
    assert!(run("ssl_fc_err", &plain, &[]).is_none());
    assert!(run("ssl_fc_early_rcvd", &plain, &[]).is_none());
}

#[test]
fn backend_errors_follow_the_backend_tls_session() {
    let tls = TestCtx { backend: Some(backend(Some(session()))), ..TestCtx::default() };
    assert_eq!(int(run("ssl_bc_err", &tls, &[])), Some(0));
    assert!(run("ssl_bc_err_str", &tls, &[]).is_none());
    let plain = TestCtx { backend: Some(backend(None)), ..TestCtx::default() };
    assert!(run("ssl_bc_err", &plain, &[]).is_none());
}

// --- req.ssl_* on the ClientHello in the request buffer ------------------------------------

/// The `application_layer_protocol_negotiation` extension (RFC 7301 section 3.1) for `names`.
fn alpn_extension(names: &[&[u8]]) -> (u16, Vec<u8>) {
    let mut list = Vec::new();
    for name in names {
        list.push(name.len() as u8);
        list.extend_from_slice(name);
    }
    let mut data = (list.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&list);
    (16, data)
}

/// A ClientHello with the given extensions, as a record.
fn hello(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&extensions_block(extensions)));
    handshake_record(0x0301, 1, &body)
}

fn with_request(payload: Vec<u8>) -> TestCtx {
    TestCtx { req_payload: Some(payload), ..TestCtx::default() }
}

/// The bytes of a binary sample.
fn raw(sample: Option<Sample<'_>>) -> Option<Vec<u8>> {
    match sample? {
        Sample::Bin(b) | Sample::Str(b) => Some(b.into_owned()),
        other => panic!("expected bytes, got {other:?}"),
    }
}

/// Every value of a multi-valued fetch, as text.
fn each(name: &str, ctx: &TestCtx) -> Vec<String> {
    let mut out = Vec::new();
    let f = fetch::lookup(name).expect("fetch").each.expect("multi-valued");
    let c: &dyn Ctx = ctx;
    f(c, &[], &mut |sample: Sample<'_>| {
        if let Sample::Str(b) = sample {
            out.push(String::from_utf8_lossy(&b).into_owned());
        }
        false
    });
    out
}

#[test]
fn req_ssl_alpn_is_the_first_name_and_each_name_in_order() {
    let ch = hello(&[alpn_extension(&[b"h2", b"http/1.1"])]);
    let c = with_request(ch);
    assert_eq!(text(run("req.ssl_alpn", &c, &[])).as_deref(), Some("h2"));
    assert_eq!(each("req.ssl_alpn", &c), vec!["h2", "http/1.1"]);
}

/// Each of the names counts also where the bytes of the client may still be on their way.
#[test]
fn a_condition_sees_every_protocol_of_a_hello_that_is_waited_for() {
    use uniproxy_acl::cond::{AclSet, Tri};
    let holds = |ctx: &TestCtx, text: &str| AclSet::new().condition(text).unwrap().eval_tri(ctx, &mut uniproxy_acl::conv::Scratch::default());
    let sent = hello(&[alpn_extension(&[b"x", b"h2", b"http/1.1"])]);
    for may_change in [false, true] {
        let whole = TestCtx { may_change, ..with_request(sent.clone()) };
        for name in ["x", "h2", "http/1.1"] {
            assert_eq!(holds(&whole, &format!("{{ req.ssl_alpn {name} }}")), Tri::Pass, "{name}");
            assert_eq!(holds(&whole, &format!("!{{ req.ssl_alpn {name} }}")), Tri::Fail, "{name}");
        }
        assert_eq!(holds(&whole, "{ req.ssl_alpn h3 }"), Tri::Fail);
        let part = TestCtx { may_change, ..with_request(sent[..20].to_vec()) };
        assert_eq!(holds(&part, "{ req.ssl_alpn h2 }"), if may_change { Tri::Miss } else { Tri::Fail });
    }
}

#[test]
fn req_ssl_alpn_skips_names_with_a_zero_byte() {
    let c = with_request(hello(&[alpn_extension(&[b"a\0b", b"h2"])]));
    assert_eq!(text(run("req.ssl_alpn", &c, &[])).as_deref(), Some("h2"));
    assert_eq!(each("req.ssl_alpn", &c), vec!["h2"]);
}

#[test]
fn req_ssl_alpn_is_absent_without_the_extension_or_with_a_bad_list() {
    let none = with_request(hello(&[sni_extension(b"example.test")]));
    assert!(run("req.ssl_alpn", &none, &[]).is_none());
    assert!(each("req.ssl_alpn", &none).is_empty());
    // The list claims 9 bytes; 3 are there. Nothing after the bad length is given.
    let mut data = vec![0, 9, 2];
    data.extend_from_slice(b"h2");
    let bad = with_request(hello(&[(16, data)]));
    assert!(run("req.ssl_alpn", &bad, &[]).is_none());
}

#[test]
fn ec_and_session_ticket_extensions_are_read_from_the_hello() {
    let with_ec = with_request(hello(&[(10, vec![0, 2, 0, 23])]));
    assert_eq!(boolean(run("req.ssl_ec_ext", &with_ec, &[])), Some(true));
    let none = with_request(hello(&[sni_extension(b"example.test")]));
    assert_eq!(boolean(run("req.ssl_ec_ext", &none, &[])), Some(false));

    assert_eq!(int(run("req.ssl_st_ext", &none, &[])), Some(0));
    let empty_ticket = with_request(hello(&[(35, Vec::new())]));
    assert_eq!(int(run("req.ssl_st_ext", &empty_ticket, &[])), Some(1));
    let ticket = with_request(hello(&[(35, vec![7; 16])]));
    assert_eq!(int(run("req.ssl_st_ext", &ticket, &[])), Some(2));
}

#[test]
fn hello_fetches_need_the_whole_hello_and_a_hello_at_all() {
    let full = hello(&[alpn_extension(&[b"h2"]), (10, vec![0, 2, 0, 23]), (35, vec![1])]);
    let cut = with_request(full[..full.len() - 1].to_vec());
    assert!(run("req.ssl_alpn", &cut, &[]).is_none(), "a cut hello gives no value yet");
    assert!(run("req.ssl_ec_ext", &cut, &[]).is_none());
    assert!(run("req.ssl_st_ext", &cut, &[]).is_none());
    let plain = with_request(b"GET / HTTP/1.1\r\n\r\n".to_vec());
    assert!(run("req.ssl_alpn", &plain, &[]).is_none());
    assert!(run("req.ssl_ec_ext", &plain, &[]).is_none());
}

#[test]
fn res_ssl_hello_type_reads_the_handshake_message_of_the_response() {
    // A ServerHello (type 2) record, complete.
    let server_hello = handshake_record(0x0303, 2, &[0u8; 38]);
    let c = TestCtx { res_payload: Some(server_hello.clone()), ..TestCtx::default() };
    assert_eq!(int(run("res.ssl_hello_type", &c, &[])), Some(2));
    assert_eq!(int(run("rep_ssl_hello_type", &c, &[])), Some(2));
    let cut = TestCtx { res_payload: Some(server_hello[..10].to_vec()), ..TestCtx::default() };
    assert!(run("res.ssl_hello_type", &cut, &[]).is_none());
    let text_reply = TestCtx { res_payload: Some(b"HTTP/1.1 200 OK\r\n".to_vec()), ..TestCtx::default() };
    assert!(run("rep_ssl_hello_type", &text_reply, &[]).is_none());
}

#[test]
fn ssl_c_der_is_the_client_certificate_as_der_and_only_on_tls() {
    let c = tls_with_client_cert(HAPROXY_CLIENT1.to_vec());
    let der = match run("ssl_c_der", &c, &[]) {
        Some(Sample::Bin(b)) => b.into_owned(),
        other => panic!("expected binary, got {other:?}"),
    };
    assert_eq!(der, HAPROXY_CLIENT1);
    let no_cert = TestCtx { ssl: true, ..TestCtx::default() };
    assert!(run("ssl_c_der", &no_cert, &[]).is_none(), "no certificate, no value");
    assert!(run("ssl_c_der", &TestCtx::get("/"), &[]).is_none(), "not a TLS connection");
}

#[test]
fn ssl_c_verify_is_zero_on_tls_because_a_failed_check_ends_the_handshake() {
    // Strict verification: a certificate that fails never reaches the rules, so 0 is the truth.
    let c = tls_with_client_cert(HAPROXY_CLIENT1.to_vec());
    assert_eq!(int(run("ssl_c_verify", &c, &[])), Some(0));
    let no_cert = TestCtx { ssl: true, ..TestCtx::default() };
    assert_eq!(int(run("ssl_c_verify", &no_cert, &[])), Some(0));
    assert!(run("ssl_c_verify", &TestCtx::get("/"), &[]).is_none(), "not a TLS connection");
}
