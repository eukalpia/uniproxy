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

#[test]
fn an_unset_secret_or_algorithm_variable_returns_an_error_code_not_none() {
    let good = token();
    let ctx = TestCtx {
        vars: vec![("txn.token".to_owned(), Sample::Str(good.as_bytes().to_vec().into()))],
        ..TestCtx::default()
    };
    let set = AclSet::new();
    let e_secret = set.expr("var(txn.token),jwt_verify_secret(HS256,txn.missing_key)").expect("compiles");
    assert_eq!(e_secret.eval(&ctx, &mut Scratch::default()), Some(Sample::Int(0)));

    let e_alg = set.expr("var(txn.token),jwt_verify_secret(txn.missing_alg,'k')").expect("compiles");
    assert_eq!(e_alg.eval(&ctx, &mut Scratch::default()), Some(Sample::Int(-1)));
}

#[test]
fn non_canonical_payload_is_refused_by_verify_and_query() {
    // "{}" is 2 bytes -> 3 base64url chars ("e30"), leaving 2 trailing bits on the 3rd char.
    let header = "eyJhbGciOiJIUzI1NiJ9";
    let bad_payload = "e31"; // decodes to "{}" under non-canonical decoder, but encodes back to "e30"
    let signed = format!("{header}.{bad_payload}");
    let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, SECRET.as_bytes()), signed.as_bytes());
    let mut sig = String::new();
    for three in tag.as_ref().chunks(3) {
        let n = three.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - three.len()));
        sig.extend((0..=three.len()).map(|i| char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63])));
    }
    let tok = format!("{signed}.{sig}");
    assert_eq!(verdict(&tok), Some(-3));

    let ctx = TestCtx {
        vars: vec![("txn.token".to_owned(), Sample::Str(tok.as_bytes().to_vec().into()))],
        ..TestCtx::default()
    };
    let e = AclSet::new().expr("var(txn.token),jwt_payload_query").expect("compiles");
    assert_eq!(e.eval(&ctx, &mut Scratch::default()), None);
}

#[cfg(unix)]
#[test]
fn non_regular_files_are_refused_by_jwt_and_list_loaders() {
    let set = AclSet::new();
    let jwt_err = set.expr("var(txn.token),jwt_verify(RS256,/dev/null)").unwrap_err().message;
    assert!(jwt_err.contains("regular file"), "expected regular-file error, got: {jwt_err}");

    let mut acl_set = AclSet::new();
    let acl_err = acl_set.add_line("acl blocked src -f /dev/null").unwrap_err().message;
    assert!(acl_err.contains("regular file"), "expected regular-file error, got: {acl_err}");

    let map_err = set.expr("path,map(/dev/null)").unwrap_err().message;
    assert!(map_err.contains("regular file"), "expected regular-file error, got: {map_err}");
}

#[test]
fn without_file_reads_refuses_new_disk_files_while_keeping_loaded_lists() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("uniproxy-acl-no-file-reads-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let loaded = dir.join("loaded.map");
    let unopened = dir.join("unopened.map");
    std::fs::write(&loaded, b"/a one\n").expect("write");
    std::fs::write(&unopened, b"/b two\n").expect("write");

    let base = AclSet::new().with_base_dir(&dir);
    // Load one map during configuration time.
    base.expr("path,map(loaded.map)").expect("config load succeeds");

    // A runtime-mode set sharing the same lists refuses new disk reads (map, -f, jwt_verify),
    // while still allowing already-loaded lists and virtual lists.
    let runtime = base.without_file_reads();
    assert!(runtime.expr("path,map(loaded.map)").is_ok());
    assert!(runtime.expr("path,map(virt@runtime)").is_ok());
    assert!(runtime.expr("path,map(unopened.map)").is_err());
    assert!(runtime.expr(&format!("path,map({})", unopened.display())).is_err());
    assert!(runtime.expr("var(txn.token),jwt_verify(RS256,loaded.map)").is_err());
    let mut rt_acl = runtime.clone();
    assert!(rt_acl.add_line("acl x path -f unopened.map").is_err());
    assert!(runtime.expr("env(PATH)").is_ok(), "this is about files alone");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn without_environment_refuses_what_reads_it() {
    let set = AclSet::new().without_environment();
    for text in ["env(PATH)", "env(PATH),bytes(0,3),hex", "str(a),concat(,,)"] {
        assert_eq!(set.expr(text).is_err(), text.starts_with("env"), "{text}");
    }
    assert!(set.condition("{ env(PATH) -m found }").is_err());
    assert!(AclSet::new().expr("env(PATH)").is_ok());
}
