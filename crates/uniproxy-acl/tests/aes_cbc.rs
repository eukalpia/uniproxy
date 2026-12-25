//! `aes_cbc_enc` and `aes_cbc_dec` (configuration.txt 7.3.1) against the AES-CBC test cases of
//! RFC 7518, Appendix B.1 to B.3 (the encryption key of each, with the same IV and plaintext).

use std::borrow::Cow;

use base64::Engine as _;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn run(expr: &str) -> Option<Vec<u8>> {
    let set = AclSet::new();
    let e = set.expr(expr).unwrap_or_else(|err| panic!("compile {expr}: {err}"));
    let mut scratch = Scratch::default();
    match e.eval(&TestCtx::default(), &mut scratch).map(|v| v.into_owned()) {
        Some(Sample::Bin(b)) => Some(b.into_owned()),
        None => None,
        other => panic!("{expr}: {other:?}"),
    }
}

const IV: &str = "1a f3 8c 2d c2 b9 6f fd d8 66 94 09 23 41 bc 04";
const PLAIN: &str = "41206369706865722073797374656d206d757374206e6f7420626520726571756972656420746f206265207365637265742c20616e64206974206d7573742062652061626c6520746f2066616c6c20696e746f207468652068616e6473206f662074686520656e656d7920776974686f757420696e636f6e76656e69656e6365";

fn encrypt_case(bits: u16, key: &str, cipher: &str) {
    let expr = format!("bin({}),aes_cbc_enc({bits},{},{})", PLAIN.replace(' ', ""), b64(&hex(IV)), b64(&hex(key)));
    assert_eq!(run(&expr), Some(hex(cipher)), "{expr}");
    let expr = format!("bin({}),aes_cbc_dec({bits},{},{})", hex(cipher).iter().map(|b| format!("{b:02x}")).collect::<String>(), b64(&hex(IV)), b64(&hex(key)));
    assert_eq!(run(&expr), Some(hex(PLAIN)), "{expr}");
}

#[test]
fn rfc7518_b1_aes_128_cbc_round_trips() {
    encrypt_case(128, "101112131415161718191a1b1c1d1e1f", "c80edfa32ddf39d5ef00c0b468834279a2e46a1b8049f792f76bfe54b903a9c9a94ac9b47ad2655c5f10f9aef71427e2fc6f9b3f399a221489f16362c703233609d45ac69864e3321cf82935ac4096c86e133314c54019e8ca7980dfa4b9cf1b384c486f3a54c51078158ee5d79de59fbd34d848b3d69550a67646344427ade54b8851ffb598f7f80074b9473c82e2db");
}

#[test]
fn rfc7518_b2_aes_192_cbc_round_trips() {
    encrypt_case(192, "18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f", "ea65da6b59e61edb419be62d19712ae5d303eeb50052d0dfd6697f77224c8edb000d279bdc14c1072654bd30944230c657bed4ca0c9f4a8466f22b226d1746214bf8cfc2400add9f5126e479663fc90b3bed787a2f0ffcbf3904be2a641d5c2105bfe591bae23b1d7449e532eef60a9ac8bb6c6b01d35d49787bcd57ef484927f280adc91ac0c4e79c7b11efc60054e3");
}

#[test]
fn rfc7518_b3_aes_256_cbc_round_trips() {
    encrypt_case(256, "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", "4affaaadb78c31c5da4b1b590d10ffbd3dd8d5d302423526912da037ecbcc7bd822c301dd67c373bccb584ad3e9279c2e6d12a1374b77f077553df829410446b36ebd97066296ae6427ea75c2e0846a11a09ccf5370dc80bfecbad28c73f09b3a3b75e662a2594410ae496b2e2e6609e31e6e02cc837f053d21f37ff4f51950bbe2638d09dd7a4930930806d0703b1f6");
}

#[test]
fn a_wrong_padding_or_a_short_key_gives_no_value() {
    // Fifteen bytes are not whole blocks.
    let expr = format!("bin({}),aes_cbc_dec(128,{},{})", "00".repeat(15), b64(&hex(IV)), b64(&hex("101112131415161718191a1b1c1d1e1f")));
    assert_eq!(run(&expr), None);
    // A block that decrypts to a padding byte of 0 is not padding.
    let expr = format!("bin({}),aes_cbc_dec(128,{},{})", "00".repeat(16), b64(&hex(IV)), b64(&hex("101112131415161718191a1b1c1d1e1f")));
    assert_eq!(run(&expr), None);
    // The key must have the size of the bits: eight bytes are too few for AES-128.
    let expr = format!("bin({}),aes_cbc_enc(128,{},{})", "00".repeat(16), b64(&hex(IV)), b64(&[1u8; 8]));
    assert_eq!(run(&expr), None);
}

#[test]
fn a_nonce_longer_than_a_block_is_cut_and_a_shorter_one_is_padded_with_zeroes() {
    let key = hex("101112131415161718191a1b1c1d1e1f");
    let full = run(&format!("bin({}),aes_cbc_enc(128,{},{})", "00".repeat(16), b64(&hex(IV)), b64(&key))).unwrap();
    let long = format!("{}ffff", IV.replace(' ', ""));
    assert_eq!(run(&format!("bin({}),aes_cbc_enc(128,{},{})", "00".repeat(16), b64(&hex(&long)), b64(&key))), Some(full));
    let short = run(&format!("bin({}),aes_cbc_enc(128,{},{})", "00".repeat(16), b64(&hex("1af38c")), b64(&key))).unwrap();
    let zero_padded = format!("1af38c{}", "00".repeat(13));
    let expected = run(&format!("bin({}),aes_cbc_enc(128,{},{})", "00".repeat(16), b64(&hex(&zero_padded)), b64(&key))).unwrap();
    assert_eq!(short, expected);
}

#[test]
fn an_aad_is_refused_for_cbc() {
    let set = AclSet::new();
    assert!(set.expr(&format!("bin(00),aes_cbc_enc(128,{},{},{})", b64(&hex(IV)), b64(&hex("101112131415161718191a1b1c1d1e1f")), b64(b"aad"))).is_err());
}

/// `aes_gcm_enc` in a rule stores the base64 tag in its variable. McGrew and Viega, GCM test case 2:
/// zero key, zero nonce, one zero block.
#[test]
fn aes_gcm_enc_stores_the_tag_in_its_variable() {
    let set = AclSet::new();
    let expr = "bin(00000000000000000000000000000000),aes_gcm_enc(128,AAAAAAAAAAAAAAAA,AAAAAAAAAAAAAAAAAAAAAA==,txn.tag)";
    let e = set.rule_expr(expr).unwrap_or_else(|err| panic!("{err}"));
    let ctx = TestCtx::default();
    let got = e.eval(&ctx, &mut Scratch::default()).map(|v| v.into_owned());
    assert_eq!(got, Some(Sample::Bin(Cow::Owned(hex("0388dace60b6a392f328c2b971b2fe78")))));
    let writes = ctx.var_writes.borrow();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].0, "txn.tag");
    assert_eq!(writes[0].1, Some(Sample::Str(Cow::Owned(b"q25H1CzsE731OmeyEle93w==".to_vec()))));
    // Outside of a rule the tag has nowhere to go.
    assert!(set.expr(expr).is_err());
}
