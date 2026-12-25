//! `jwt_decrypt_secret` and `jwt_decrypt_jwk` (configuration.txt 7.3.1). The vectors are RFC 7516
//! Appendix A.3 (A128KW with A128CBC-HS256), and tokens made outside this crate: the AES-CBC part
//! with `openssl enc -aes-N-cbc -K <cek-half> -iv <iv>`, the tag with HMAC from Python's `hmac`.
//! Each one has the header `{"alg":"dir","enc":E}`, IV = bytes 0..16, the CEK = bytes 0..n, the
//! plaintext "Live long and prosper.", and AL = the bit length of the encoded header.

use std::borrow::Cow;

use base64::Engine as _;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

const PLAIN: &[u8] = b"Live long and prosper.";

/// RFC 7516, A.3: `{"alg":"A128KW","enc":"A128CBC-HS256"}`, key `GawgguFyGrWKav7AX4VKUg`.
const RFC_A3: &str = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ.AxY8DCtDaGlsbGljb3RoZQ.KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY.U0m_YmjN04DJvceFICbCVQ";
const RFC_A3_KEY: &str = "GawgguFyGrWKav7AX4VKUg";

/// `dir` with A192CBC-HS384; the CEK is bytes 0..48.
const DIR_192: &str = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTkyQ0JDLUhTMzg0In0..AAECAwQFBgcICQoLDA0ODw.qswNTTg8yi7C2fg-wshidBkyw4bBMtat3jWLd_zNx98.Rc8lxIRu69KhNtrkw13S06IMXinVSjiI";
/// `dir` with A256CBC-HS512; the CEK is bytes 0..64.
const DIR_256: &str = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIn0..AAECAwQFBgcICQoLDA0ODw.U7Gs5skwT6Cee_urpU6r5paE6mt3O6t01JxbmtT0Egg.GNDEJcPhJ8yLvC1Y7WGt3rLdb47m_tqiHHHCF9nJ7C8";
/// `dir` with A128CBC-HS256; the CEK is bytes 0..32.
const DIR_128: &str = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0..AAECAwQFBgcICQoLDA0ODw.Ug1uj3Oq7IKIpHqVD_GUHz-RpzSSOrqwSRD-4saUpLI.du0TfDqjTcCNsYbVxrNk6Q";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The converter applied to `token` in a variable; the key is `expr_key`, a converter argument.
fn decrypt(token: &str, converter: &str) -> Option<Sample<'static>> {
    let set = AclSet::new();
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.t".to_owned(), Sample::Str(Cow::Owned(token.as_bytes().to_vec()))));
    let e = set.expr(&format!("var(txn.t),{converter}")).unwrap_or_else(|err| panic!("{converter}: {err}"));
    e.eval(&ctx, &mut Scratch::default()).map(|v| v.into_owned())
}

fn plain() -> Option<Sample<'static>> {
    Some(Sample::Bin(Cow::Owned(PLAIN.to_vec())))
}

fn jwk(k: &str) -> String {
    format!("jwt_decrypt_jwk('{{\"kty\":\"oct\",\"k\":\"{k}\"}}')")
}

#[test]
fn rfc7516_a3_a128kw_with_a128cbc_hs256() {
    assert_eq!(decrypt(RFC_A3, &jwk(RFC_A3_KEY)), plain());
}

#[test]
fn dir_with_the_cbc_hs_family_from_openssl() {
    assert_eq!(decrypt(DIR_128, &format!("jwt_decrypt_secret({})", b64(&(0u8..32).collect::<Vec<_>>()))), plain());
    assert_eq!(decrypt(DIR_192, &format!("jwt_decrypt_secret({})", b64(&(0u8..48).collect::<Vec<_>>()))), plain());
    assert_eq!(decrypt(DIR_256, &format!("jwt_decrypt_secret({})", b64(&(0u8..64).collect::<Vec<_>>()))), plain());
}

#[test]
fn a_tampered_tag_gives_no_value_before_anything_is_decrypted() {
    // The last character of the tag changed: the tag is 32 bytes, so the last character holds bits.
    let bad = DIR_256.replace("GNDEJcPhJ8yLvC1Y7WGt3rLdb47m_tqiHHHCF9nJ7C8", "GNDEJcPhJ8yLvC1Y7WGt3rLdb47m_tqiHHHCF9nJ7C9");
    let key = format!("jwt_decrypt_secret({})", b64(&(0u8..64).collect::<Vec<_>>()));
    assert_eq!(decrypt(&bad, &key), None);
    // A different key does not verify either.
    let other = format!("jwt_decrypt_secret({})", b64(&(1u8..65).collect::<Vec<_>>()));
    assert_eq!(decrypt(DIR_256, &other), None);
}

#[test]
fn a_key_of_the_wrong_kind_or_size_gives_no_value() {
    assert_eq!(decrypt(RFC_A3, &jwk("AAAA")), None);
    assert_eq!(decrypt(DIR_128, &format!("jwt_decrypt_secret({})", b64(&[0u8; 8]))), None);
}

#[test]
fn algorithms_that_are_not_managed_give_no_value() {
    // RSA-OAEP needs an RSA key; A192GCM and A192GCMKW need AES-192-GCM, which ring does not have.
    let header = |h: &str| format!("{}..AA.AA.AA", b64url(h.as_bytes()));
    let key = jwk(RFC_A3_KEY);
    assert_eq!(decrypt(&header(r#"{"alg":"RSA-OAEP","enc":"A128CBC-HS256"}"#), &key), None);
    assert_eq!(decrypt(&header(r#"{"alg":"dir","enc":"A192GCM"}"#), &key), None);
    assert_eq!(decrypt(&header(r#"{"alg":"A192GCMKW","enc":"A128GCM","iv":"AA","tag":"AA"}"#), &key), None);
    // A critical header asks for extensions that are not known here.
    assert_eq!(decrypt(&header(r#"{"alg":"dir","enc":"A128CBC-HS256","crit":["exp"]}"#), &key), None);
}
