//! `jwt_verify`, `jwt_verify_cert`, `jwt_verify_secret`. The tokens were signed with openssl and
//! Python's hmac; of the keys only the public halves are here.

use std::path::{Path, PathBuf};

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

const SECRET: &str = "your-256-bit-secret";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/jwt")
}

/// The token that was signed with `alg`.
fn token(alg: &str) -> String {
    let all = include_str!("fixtures/jwt/tokens.txt");
    let line = all.lines().find_map(|l| l.strip_prefix(alg)?.strip_prefix(' '));
    line.unwrap_or_else(|| panic!("no token for {alg}")).to_owned()
}

fn text(s: &str) -> Sample<'static> {
    Sample::Str(s.as_bytes().to_vec().into())
}

/// The verdict of `check` on `token`, with the algorithm `txn.alg` and the secret `txn.key`.
fn verdict(token: &str, check: &str, alg: &str, key: &str) -> Option<i64> {
    let ctx = TestCtx {
        vars: vec![("txn.token".to_owned(), text(token)), ("txn.alg".to_owned(), text(alg)), ("txn.key".to_owned(), text(key))],
        ..TestCtx::default()
    };
    let set = AclSet::new().with_base_dir(dir());
    let e = set.expr(&format!("var(txn.token),{check}")).unwrap_or_else(|e| panic!("{check}: {e}"));
    match e.eval(&ctx, &mut Scratch::default()) {
        Some(Sample::Int(v)) => Some(v),
        None => None,
        other => panic!("{check}: {other:?}"),
    }
}

fn error(check: &str) -> String {
    match AclSet::new().with_base_dir(dir()).expr(&format!("var(txn.token),{check}")) {
        Ok(_) => panic!("{check} is accepted"),
        Err(e) => e.message,
    }
}

/// `token` with another header, and the signature it had.
fn with_header(token: &str, header: &str) -> String {
    let rest = token.split_once('.').expect("a token").1;
    format!("{}.{rest}", b64(header.as_bytes()))
}

fn b64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let n = three.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - three.len()));
        out.extend((0..=three.len()).map(|i| char::from(DIGITS[(n >> (18 - 6 * i)) as usize & 63])));
    }
    out
}

#[test]
fn a_token_is_good_with_the_key_that_signed_it() {
    for (alg, file) in [
        ("RS256", "rsa.pem"),
        ("RS256", "rsa-pkcs1.pem"),
        ("RS256", "rsa-cert.pem"),
        ("PS256", "rsa.pem"),
        ("ES256", "ec256.pem"),
        ("ES384", "ec384.pem"),
    ] {
        for how in ["jwt_verify", "jwt_verify_cert"] {
            assert_eq!(verdict(&token(alg), &format!("{how}({alg},{file})"), "", ""), Some(1), "{how} {alg} {file}");
            assert_eq!(verdict(&token(alg), &format!("{how}(txn.alg,{file})"), alg, ""), Some(1), "{how} {alg} {file}");
        }
    }
    for alg in ["HS256", "HS512"] {
        for check in [
            format!("jwt_verify({alg},'{SECRET}')"),
            format!("jwt_verify({alg},txn.key)"),
            format!("jwt_verify_secret({alg},'{SECRET}')"),
            "jwt_verify_secret(txn.alg,txn.key)".to_owned(),
        ] {
            assert_eq!(verdict(&token(alg), &check, alg, SECRET), Some(1), "{check}");
        }
    }
}

#[test]
fn a_changed_token_and_another_key_are_not_good() {
    for (alg, check) in [
        ("RS256", "jwt_verify(RS256,rsa.pem)".to_owned()),
        ("PS256", "jwt_verify(PS256,rsa.pem)".to_owned()),
        ("ES256", "jwt_verify(ES256,ec256.pem)".to_owned()),
        ("ES384", "jwt_verify(ES384,ec384.pem)".to_owned()),
        ("HS256", format!("jwt_verify(HS256,'{SECRET}')")),
    ] {
        let good = token(alg);
        let parts: Vec<&str> = good.split('.').collect();
        let payload = b64(br#"{"sub":"admin"}"#);
        assert_eq!(verdict(&format!("{}.{payload}.{}", parts[0], parts[2]), &check, "", ""), Some(0), "{alg}: payload");
        assert_eq!(verdict(&format!("{}.{}.{}", parts[0], parts[1], b64(&[0; 64])), &check, "", ""), Some(0), "{alg}: signature");
    }
    assert_eq!(verdict(&token("HS256"), "jwt_verify_secret(HS256,'another')", "", ""), Some(0));
}

/// The name of a public key's file, and what is in it, are known to everybody.
#[test]
fn a_public_key_is_never_a_secret() {
    let header = b64(br#"{"alg":"HS256"}"#);
    let signed = format!("{header}.{}", b64(br#"{"sub":"admin"}"#));
    let pem = std::fs::read(dir().join("rsa.pem")).expect("the key");
    for secret in [b"rsa.pem".as_slice(), &pem] {
        let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret), signed.as_bytes());
        let forged = format!("{signed}.{}", b64(tag.as_ref()));
        for how in ["jwt_verify", "jwt_verify_cert"] {
            assert_eq!(verdict(&forged, &format!("{how}(txn.alg,rsa.pem)"), "HS256", ""), Some(-2));
            assert_eq!(verdict(&forged, &format!("{how}(RS256,rsa.pem)"), "", ""), Some(0));
        }
    }
}

#[test]
fn no_token_is_good_without_a_signature() {
    let none = format!("{}.{}.", b64(br#"{"alg":"none"}"#), b64(b"{}"));
    assert_eq!(verdict(&none, "jwt_verify(txn.alg,rsa.pem)", "none", ""), Some(-2));
    assert_eq!(verdict(&none, "jwt_verify_secret(txn.alg,k)", "none", ""), Some(-2));
    assert_eq!(verdict(&none, "jwt_verify_secret(HS256,k)", "", ""), Some(-3));
    assert!(error("jwt_verify(none,rsa.pem)").contains("no signature"));
    // A variable that was not filled is a secret that everybody has.
    let signed = format!("{}.{}", b64(br#"{"alg":"HS256"}"#), b64(b"{}"));
    let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b""), signed.as_bytes());
    assert_eq!(verdict(&format!("{signed}.{}", b64(tag.as_ref())), "jwt_verify_secret(HS256,txn.key)", "", ""), Some(0));
}

#[test]
fn the_header_must_agree_with_the_algorithm_and_ask_for_nothing_unknown() {
    // The signature of a header is that of the bytes, so these fail before it is looked at: the
    // same tag over the changed header is what an HMAC key would give.
    let sign = |header: &str| {
        let signed = format!("{}.{}", b64(header.as_bytes()), b64(b"{}"));
        let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"k"), signed.as_bytes());
        format!("{signed}.{}", b64(tag.as_ref()))
    };
    let check = "jwt_verify_secret(HS256,k)";
    assert_eq!(verdict(&sign(r#"{"alg":"HS256"}"#), check, "", ""), Some(1));
    assert_eq!(verdict(&sign(r#"{"alg":"HS384"}"#), check, "", ""), Some(0));
    assert_eq!(verdict(&sign(r#"{"typ":"JWT"}"#), check, "", ""), Some(0));
    assert_eq!(verdict(&sign(r#"{"alg":"HS256","crit":["exp"]}"#), check, "", ""), Some(0));
    for broken in ["[]", "\"HS256\"", "{", ""] {
        assert_eq!(verdict(&sign(broken), check, "", ""), Some(-3), "{broken}");
    }
    assert_eq!(verdict(&with_header(&token("RS256"), r#"{"alg":"PS256"}"#), "jwt_verify(RS256,rsa.pem)", "", ""), Some(0));
}

#[test]
fn what_is_not_a_token_is_told_apart() {
    let check = "jwt_verify_secret(HS256,k)";
    let good = token("HS256");
    for bad in ["", "a", "a.b", "a.b.", "a.b.c.d", "..", &format!("{good}."), &format!("{good}="), &format!("{good}!"), &"a.b.c".repeat(20_000)] {
        assert_eq!(verdict(bad, check, "", ""), Some(-3), "{:.40}", bad);
    }
    assert_eq!(verdict(&good, "jwt_verify_secret(txn.alg,k)", "HS999", ""), Some(-1));
    assert_eq!(verdict(&good, "jwt_verify_secret(txn.alg,k)", "RS256", ""), Some(-2));
}

#[test]
fn a_configuration_that_can_never_work_is_an_error() {
    for (check, says) in [
        ("jwt_verify(HS999,k)", "unknown algorithm"),
        ("jwt_verify(ES512,ec256.pem)", "P-521"),
        ("jwt_verify(RS256,ec256.pem)", "does not fit a key on the curve P-256"),
        ("jwt_verify(ES256,ec384.pem)", "does not fit a key on the curve P-384"),
        ("jwt_verify(ES256,rsa.pem)", "does not fit an RSA key"),
        ("jwt_verify(RS256,rsa-1024.pem)", "1024 bits"),
        ("jwt_verify(RS256,tokens.txt)", "neither"),
        ("jwt_verify(RS256,missing.pem)", "missing.pem"),
        ("jwt_verify(RS256,txn.key)", "not in a variable"),
        ("jwt_verify(txn.alg,some-secret)", "jwt_verify_secret"),
        ("jwt_verify_cert(HS256,rsa.pem)", "does not fit"),
        ("jwt_verify_cert(HS256,txn.key)", "jwt_verify_secret"),
        ("jwt_verify_secret(RS256,k)", "jwt_verify_cert"),
        ("jwt_verify_secret(HS256,'')", "empty"),
    ] {
        let e = error(check);
        assert!(e.contains(says), "{check}: {e}");
    }
}

/// A certificate that a variable names (`jwt_verify_cert(txn.alg,txn.key)`): only one that is for tokens, by its name.
#[test]
fn a_variable_names_only_a_certificate_that_is_for_tokens() {
    let set = AclSet::new().with_base_dir(dir());
    let expr = |check: &str| set.expr(&format!("var(txn.token),{check}")).unwrap_or_else(|e| panic!("{check}: {}", e.message));
    let ask = |e: &uniproxy_acl::cond::Expr, alg: &str, name: &str| {
        let vars = vec![("txn.token".to_owned(), text(&token(alg))), ("txn.alg".to_owned(), text(alg)), ("txn.key".to_owned(), text(name))];
        match e.eval(&TestCtx { vars, ..TestCtx::default() }, &mut Scratch::default()) {
            Some(Sample::Int(v)) => v,
            other => panic!("{other:?}"),
        }
    };
    let keys = set.lists().token_keys();
    let (named, own) = (expr("jwt_verify_cert(txn.alg,txn.key)"), expr("jwt_verify_cert(txn.alg,rsa.pem)"));
    assert_eq!(ask(&own, "RS256", ""), 1);
    // The file of a rule is for that rule, and no name opens a file.
    for name in ["rsa.pem", "ec256.pem", "", "../jwt/rsa.pem"] {
        assert_eq!(ask(&named, "RS256", name), -5, "{name}");
    }
    keys.load("@web/api", &dir().join("rsa-cert.pem")).expect("a certificate");
    keys.load("ec", &dir().join("ec256.pem")).expect("a public key");
    assert_eq!((ask(&named, "RS256", "@web/api"), ask(&named, "ES256", "ec")), (1, 1));
    assert_eq!((ask(&named, "RS256", "ec"), ask(&named, "HS256", "ec")), (-2, -2), "the key decides which algorithms are possible");
    assert_eq!(ask(&expr("jwt_verify_cert(RS256,'@web/api')"), "RS256", ""), 1, "a rule may use the name as well");
    assert!(keys.load("none", &dir().join("missing.pem")).is_err());
    assert!(keys.load("txn.key", &dir().join("rsa.pem")).is_err(), "a rule would take it for a variable");
    assert_eq!(keys.names(), ["@web/api", "ec", "rsa.pem"]);
}

/// `del ssl jwt`, `add ssl jwt` and `commit ssl cert`: rules that are compiled see them at once.
#[test]
fn a_key_that_is_taken_away_is_good_for_no_token() {
    let set = AclSet::new().with_base_dir(dir());
    let own = set.expr("var(txn.token),jwt_verify_cert(RS256,rsa.pem)").expect("an expression");
    let ctx = TestCtx { vars: vec![("txn.token".to_owned(), text(&token("RS256")))], ..TestCtx::default() };
    let is = |n: i64| matches!(own.eval(&ctx, &mut Scratch::default()), Some(Sample::Int(v)) if v == n);
    let keys = set.lists().token_keys();
    assert!(is(1) && keys.switch("rsa.pem", false) && is(-7) && keys.names().is_empty());
    let pem = std::fs::read(dir().join("rsa-cert.pem")).expect("the certificate");
    let der = x509_parser::pem::parse_x509_pem(&pem).expect("PEM").1.contents;
    assert!(keys.renew("rsa.pem", &der).is_ok() && is(-7), "a new certificate does not bring it back");
    assert!(keys.switch("rsa.pem", true) && is(1));
    // Another key: what the old one signed is good no more.
    let other = rcgen::generate_simple_self_signed(vec!["a.test".to_owned()]).expect("a certificate");
    assert!(keys.renew("rsa.pem", other.cert.der()).is_ok() && is(-2));
    keys.add("rsa.pem", &der).expect("a certificate");
    assert!(is(1));
    assert!(keys.renew("rsa.pem", b"no certificate").is_err() && is(-7), "a key that nobody can read is no key");
    assert!(!keys.switch("unknown", true) && keys.renew("unknown", &der).is_ok() && !keys.names().contains(&"unknown".to_owned()));
}

/// -3 is not 0.
#[test]
fn a_verdict_does_not_read_as_a_truth_value() {
    let set = AclSet::new().with_base_dir(dir());
    let cond = |c: &str| set.condition(&format!("if {{ var(txn.token),jwt_verify_secret(HS256,k){c} }}")).map(|_| ()).map_err(|e| e.message);
    assert_eq!(cond(" 1"), Ok(()));
    assert_eq!(cond(" -m int lt 0"), Ok(()));
    for wrong in [" -m bool", " -m found", ",bool"] {
        assert!(cond(wrong).unwrap_err().contains("compare with 1"), "{wrong}");
    }
}
