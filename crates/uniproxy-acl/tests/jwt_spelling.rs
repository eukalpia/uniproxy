//! A JWT has one spelling. The base64url decoder takes the bits after the last whole byte as they
//! come, so a segment with other bits there decodes to the same bytes: the signature of a token
//! would then have more than one form that verifies.

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

const SECRET: &str = "your-256-bit-secret";

/// The token that the fixtures have, signed with HS256 and `SECRET`.
fn token() -> String {
    let all = include_str!("fixtures/jwt/tokens.txt");
    all.lines().find_map(|l| l.strip_prefix("HS256")?.strip_prefix(' ')).expect("a HS256 token").to_owned()
}

fn verdict(token: &str) -> Option<i64> {
    let ctx = TestCtx { vars: vec![("txn.token".to_owned(), Sample::Str(token.as_bytes().to_vec().into()))], ..TestCtx::default() };
    let e = AclSet::new().expr(&format!("var(txn.token),jwt_verify(HS256,'{SECRET}')")).expect("compiles");
    match e.eval(&ctx, &mut Scratch::default()) {
        Some(Sample::Int(v)) => Some(v),
        None => None,
        other => panic!("{other:?}"),
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[test]
fn a_signature_with_other_trailing_bits_is_not_good() {
    let good = token();
    assert_eq!(verdict(&good), Some(1));
    let (head, sig) = good.rsplit_once('.').expect("a token");
    // 43 characters carry 256 bits and 2 are left over: the last character's lowest two bits
    // are not part of the signature.
    assert_eq!(sig.len() % 4, 3, "the fixture's signature leaves bits over");
    let last = sig.as_bytes()[sig.len() - 1];
    let value = ALPHABET.iter().position(|&c| c == last).expect("base64url");
    let other = char::from(ALPHABET[value ^ 1]);
    let forged = format!("{head}.{}{other}", &sig[..sig.len() - 1]);
    assert_ne!(forged, good);
    // Not a token: the segment is not spelled the one way it decodes.
    assert_eq!(verdict(&forged), Some(-3));
}
