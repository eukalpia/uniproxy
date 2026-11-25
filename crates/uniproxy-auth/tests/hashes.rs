//! Password hash verification, config-time validation and cost limits.
//!
//! Vectors:
//! - `$6$` and `$5$` (default and explicit `rounds=100000`): from the sha-crypt crate tests
//!   (`sha-crypt/tests/mcf.rs`), password `foobar`.
//! - `$2a$05$...` for `U*U`: the OpenBSD crypt_blowfish test vector. The `$2b$`/`$2y$`
//!   variants reuse the same body, since the bcrypt crate treats them identically.
//! - `$1$saltsalt$...` for `foobar`: produced with `openssl passwd -1 -salt saltsalt`
//!   (LibreSSL 3.3.6), an independent implementation.

use uniproxy_auth::{ConfigError, Options, Userlist};

const SHA512_DEFAULT: &str = "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/";
const SHA512_100K: &str = "$6$rounds=100000$exn6tVc2j/MZD8uG$BI1Xh8qQSK9J4m14uwy7abn.ctj/TIAzlaVCto0MQrOFIeTXsc1iwzH16XEWo/a7c7Y9eVJvufVzYAs4EsPOy0";
const SHA256_DEFAULT: &str = "$5$9aEeVXnCiCNHUjO/$FrVBcjyJukRaE6inMYazyQv1DBnwaKfom.71ebgQR/0";
const SHA256_100K: &str =
    "$5$rounds=100000$PhW/wpSsmgIMKsTW$d9kDD8dQNu3r0Ky.xcOEhdin6EQRebrHfNKDRwWP/pB";
const BCRYPT_2A: &str = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
const MD5_SALTSALT: &str = "$1$saltsalt$Tr28OVxBsMASC43Zk2Dh9/";

fn weak_ok() -> Options {
    Options {
        allow_weak_hashes: true,
        ..Options::default()
    }
}

fn list_with(hash: &str, opts: &Options) -> Result<Userlist, ConfigError> {
    let line = format!("user tiger password {hash}");
    Userlist::parse_with([line.as_str()], opts)
}

fn accepts(hash: &str, password: &str, opts: &Options) -> bool {
    let list = list_with(hash, opts).expect("vector must be accepted");
    let header = basic(&format!("tiger:{password}"));
    list.check(Some(header.as_bytes())) == Some("tiger")
}

fn basic(creds: &str) -> String {
    format!("Basic {}", b64(creds.as_bytes()))
}

fn b64(input: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn sha512_crypt_known_vectors_verify() {
    let opts = Options::default();
    assert!(accepts(SHA512_DEFAULT, "foobar", &opts));
    assert!(accepts(SHA512_100K, "foobar", &opts));
    assert!(!accepts(SHA512_DEFAULT, "foobaz", &opts));
    assert!(!accepts(SHA512_100K, "", &opts));
}

#[test]
fn sha256_crypt_known_vectors_verify() {
    let opts = Options::default();
    assert!(accepts(SHA256_DEFAULT, "foobar", &opts));
    assert!(accepts(SHA256_100K, "foobar", &opts));
    assert!(!accepts(SHA256_DEFAULT, "Foobar", &opts));
}

#[test]
fn bcrypt_known_vector_verifies_for_all_accepted_versions() {
    let opts = Options::default();
    assert!(accepts(BCRYPT_2A, "U*U", &opts));
    assert!(!accepts(BCRYPT_2A, "U*V", &opts));
    let body = &BCRYPT_2A[4..];
    for prefix in ["$2b$", "$2y$"] {
        let hash = format!("{prefix}{body}");
        assert!(accepts(&hash, "U*U", &opts), "{prefix} must verify");
        assert!(!accepts(&hash, "U*X", &opts), "{prefix} must reject");
    }
}

#[test]
fn md5_crypt_vector_needs_the_import_flag() {
    assert!(accepts(MD5_SALTSALT, "foobar", &weak_ok()));
    assert!(!accepts(MD5_SALTSALT, "foobaz", &weak_ok()));
    let err = list_with(MD5_SALTSALT, &Options::default()).unwrap_err();
    assert!(err.to_string().contains("MD5"), "got: {err}");
    assert!(err.to_string().contains("allow_weak_hashes"), "got: {err}");
}

#[test]
fn des_crypt_is_refused_even_with_the_flag() {
    // 13 characters, no '$' prefix: traditional crypt(3) DES.
    let err = list_with("abVbJXzHUY99s", &weak_ok()).unwrap_err();
    assert!(err.to_string().contains("DES"), "got: {err}");
}

#[test]
fn yescrypt_is_refused_with_a_clear_error() {
    let err = list_with(
        "$y$j9T$abcdefgh$0123456789012345678901234567890123456789012",
        &weak_ok(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("yescrypt"), "got: {err}");
}

#[test]
fn malformed_hashes_are_config_errors() {
    let cases = [
        ("$6$", "truncated sha512"),
        (
            "$6$$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/",
            "empty salt",
        ),
        (
            "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiK",
            "digest too short",
        ),
        (
            "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/$",
            "trailing field",
        ),
        (
            "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiK*",
            "bad alphabet",
        ),
        (
            "$6$rounds=abc$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/",
            "non-numeric rounds",
        ),
        (
            "$5$9aEeVXnCiCNHUjO/$FrVBcjyJukRaE6inMYazyQv1DBnwaKfom.71ebgQR/",
            "sha256 digest too short",
        ),
        ("$2b$12$short", "short bcrypt"),
        (
            "$2b$1x$L6Bc/AlTQHyd9liGgGEZyOFLPHNgyxeEPfgYfBCVxJ7JIlwxyVU3u",
            "non-numeric cost",
        ),
        (
            "$2x$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
            "buggy 2x variant",
        ),
        ("$7$whatever", "unknown id"),
        ("secret", "plaintext in password directive"),
        ("", "empty hash"),
    ];
    for (hash, why) in cases {
        assert!(
            list_with(hash, &weak_ok()).is_err(),
            "{why}: {hash:?} must be refused"
        );
    }
}

#[test]
fn bcrypt_cost_above_14_is_refused() {
    let hash = "$2b$15$L6Bc/AlTQHyd9liGgGEZyOFLPHNgyxeEPfgYfBCVxJ7JIlwxyVU3u";
    let err = list_with(hash, &Options::default()).unwrap_err();
    assert!(err.to_string().contains("cost"), "got: {err}");
}

#[test]
fn bcrypt_cost_below_4_is_refused() {
    let hash = "$2b$03$L6Bc/AlTQHyd9liGgGEZyOFLPHNgyxeEPfgYfBCVxJ7JIlwxyVU3u";
    assert!(list_with(hash, &Options::default()).is_err());
}

#[test]
fn bcrypt_cost_14_is_accepted() {
    let hash = "$2b$14$L6Bc/AlTQHyd9liGgGEZyOFLPHNgyxeEPfgYfBCVxJ7JIlwxyVU3u";
    assert!(list_with(hash, &Options::default()).is_ok());
}

#[test]
fn sha_crypt_rounds_above_one_million_are_refused() {
    let hash = "$6$rounds=1000001$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/";
    let err = list_with(hash, &Options::default()).unwrap_err();
    assert!(err.to_string().contains("rounds"), "got: {err}");
    assert!(err.to_string().contains("1000000"), "got: {err}");
}

#[test]
fn sha_crypt_rounds_at_one_million_are_accepted_at_config_time() {
    let hash = "$6$rounds=1000000$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/";
    assert!(list_with(hash, &Options::default()).is_ok());
}

#[test]
fn sha_crypt_rounds_below_1000_are_refused() {
    // glibc silently clamps these; we refuse instead of changing the meaning.
    let hash = "$5$rounds=999$9aEeVXnCiCNHUjO/$FrVBcjyJukRaE6inMYazyQv1DBnwaKfom.71ebgQR/0";
    assert!(list_with(hash, &Options::default()).is_err());
}

#[test]
fn plaintext_is_accepted_and_warned_about() {
    let list = Userlist::parse(["user scott insecure-password 'elgato'"]).unwrap();
    assert_eq!(
        list.check(Some(basic("scott:elgato").as_bytes())),
        Some("scott")
    );
    assert_eq!(list.check(Some(basic("scott:elgat").as_bytes())), None);
    assert_eq!(list.warnings().len(), 1);
    assert!(list.warnings()[0].contains("scott"));
    assert!(list.warnings()[0].contains("plaintext"));
}

#[test]
fn hashed_users_produce_no_warnings() {
    let list = list_with(SHA512_DEFAULT, &Options::default()).unwrap();
    assert!(list.warnings().is_empty());
}

#[test]
fn empty_plaintext_password_is_refused() {
    assert!(Userlist::parse(["user x insecure-password ''"]).is_err());
}
