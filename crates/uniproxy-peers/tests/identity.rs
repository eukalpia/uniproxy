//! Who a TLS client is: the names of its certificate, and the handshake that must name one of them.

use uniproxy_peers::handshake::{STATUS_OK, STATUS_PEER, encode_status};
use uniproxy_peers::identity::certificate_names;
use uniproxy_peers::session::{CloseReason, Role, Session};

/// `san.der`: subject CN "other", subject alternative name DNS "node-a".
const SAN_CERT: &str = "30820220308201c6a003020102020900fbda8d4cc2b3bc03300a06082a8648ce3d0403023010310e300c06035504030c056f74686572301e170d3236313232343233333033325a170d3336313232313233333033325a3010310e300c06035504030c056f746865723082014b3082010306072a8648ce3d02013081f7020101302c06072a8648ce3d0101022100ffffffff00000001000000000000000000000000ffffffffffffffffffffffff305b0420ffffffff00000001000000000000000000000000fffffffffffffffffffffffc04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b031500c49d360886e704936a6678e1139d26b7819f7e900441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63255102010103420004f69864d9f114bcf3585705afb275d07a3c4639ef002722a3b03323d3b5217eb3a57df10b13860bac9cb7912ef561f2697884e2715a28327336b9b6a1379313a9a315301330110603551d11040a300882066e6f64652d61300a06082a8648ce3d0403020348003045022100f94f9eda242ad59f3ccbc2160a967e903d360d3e912ff1fde11f63bf76a993bc02206b2d900e4fdfeeec815bf102d8754ebb04c121f78f10f9b8b63a742c3d7f32df";

/// `cn.der`: no alternative names, subject CN "node-b".
const CN_CERT: &str = "30820207308201ac020900f62e0038e2e19404300a06082a8648ce3d0403023011310f300d06035504030c066e6f64652d62301e170d3236313232343233333033325a170d3336313232313233333033325a3011310f300d06035504030c066e6f64652d623082014b3082010306072a8648ce3d02013081f7020101302c06072a8648ce3d0101022100ffffffff00000001000000000000000000000000ffffffffffffffffffffffff305b0420ffffffff00000001000000000000000000000000fffffffffffffffffffffffc04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b031500c49d360886e704936a6678e1139d26b7819f7e900441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63255102010103420004d4c7eee7cd9b95d3b63c716eb6b0f8fdb4edf200dae1d9b9a8c71d2d71767bc7501ee8528e08cf387b2dd28440f4da8c8d83141976c83280e9fc21f51632f0b2300a06082a8648ce3d0403020349003046022100b1c3c0ff74c050c48ae3bb4a4a9e45192efa5a0449178f4ff79481284abf81cb022100fbd1679944e43799e24cb2c6d28b04344cef323ec37fabe68c5649b4492bb03a";

fn der(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn names_come_from_the_alternative_names_when_there_are_any() {
    assert_eq!(certificate_names(&der(SAN_CERT)), ["node-a"]);
}

#[test]
fn common_name_names_a_certificate_without_alternative_names() {
    assert_eq!(certificate_names(&der(CN_CERT)), ["node-b"]);
}

#[test]
fn garbage_names_nobody() {
    assert!(certificate_names(b"not a certificate").is_empty());
    assert!(certificate_names(&[]).is_empty());
}

/// Accepting session "b" that knows "a" and "c", with `names` as the names of its certificate.
fn accepting(names: Option<Vec<String>>) -> Session {
    let s = Session::new(Role::Accept, "b", "a")
        .unwrap()
        .with_known_peers(&["a", "c"]);
    match names {
        Some(n) => s.with_certificate_names(n),
        None => s,
    }
}

fn output(s: &mut Session) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(f) = s.poll_output() {
        out.extend_from_slice(&f);
    }
    out
}

#[test]
fn peer_named_by_its_certificate_is_accepted() {
    let mut s = accepting(Some(vec!["A".into()]));
    s.feed(b"HAProxyS 2.1\nb\na 0 1\n");
    assert!(s.is_established());
    assert!(output(&mut s).starts_with(&encode_status(STATUS_OK)));
}

#[test]
fn valid_certificate_of_another_member_is_refused() {
    // The certificate is valid (the CA signed it), but it is c's. Claiming to be a is refused.
    let mut s = accepting(Some(vec!["c".into()]));
    s.feed(b"HAProxyS 2.1\nb\na 0 1\n");
    assert!(!s.is_established());
    assert_eq!(output(&mut s), encode_status(STATUS_PEER));
    assert_eq!(
        s.close_reason(),
        Some(&CloseReason::UncertifiedPeer { claimed: "a".into(), names: vec!["c".into()] })
    );
}

#[test]
fn certificate_without_a_name_refuses_every_peer() {
    let mut s = accepting(Some(Vec::new()));
    s.feed(b"HAProxyS 2.1\nb\na 0 1\n");
    assert!(!s.is_established());
    assert_eq!(output(&mut s), encode_status(STATUS_PEER));
}

#[test]
fn without_a_certificate_the_handshake_names_decide_as_before() {
    let mut s = accepting(None);
    s.feed(b"HAProxyS 2.1\nb\nc 0 1\n");
    assert!(s.is_established());
}

#[test]
fn a_stranger_with_a_valid_certificate_is_an_unknown_peer_not_an_uncertified_one() {
    let mut s = accepting(Some(vec!["x".into()]));
    s.feed(b"HAProxyS 2.1\nb\nq 0 1\n");
    assert_eq!(output(&mut s), encode_status(STATUS_PEER));
    assert_eq!(s.close_reason(), Some(&CloseReason::UnknownPeer { claimed: "q".into() }));
}
