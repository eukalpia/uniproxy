//! RFC 7617 `Authorization: Basic` parsing and strict base64 (RFC 4648 section 4).

use uniproxy_auth::{BasicAuthError, parse_basic};

fn ok(header: &str) -> (Vec<u8>, Vec<u8>) {
    let c = parse_basic(header.as_bytes()).unwrap_or_else(|e| panic!("{header:?}: {e:?}"));
    (c.user().to_vec(), c.password().to_vec())
}

fn err(header: &[u8]) -> BasicAuthError {
    parse_basic(header).expect_err("must be refused")
}

#[test]
fn basic_credentials_split_at_first_colon() {
    assert_eq!(ok("Basic Zm9vOmJhcg=="), (b"foo".to_vec(), b"bar".to_vec()));
    // Password may contain ':'; the user-id may not, and the split is at the first one.
    assert_eq!(
        ok("Basic dXNlcjpwYXNzOndvcmQ="),
        (b"user".to_vec(), b"pass:word".to_vec())
    );
}

#[test]
fn scheme_is_case_insensitive() {
    for scheme in ["basic", "BASIC", "bAsIc"] {
        assert_eq!(ok(&format!("{scheme} Zm9vOmJhcg==")).0, b"foo");
    }
}

#[test]
fn surrounding_optional_whitespace_is_trimmed() {
    assert_eq!(ok(" Basic Zm9vOmJhcg== ").0, b"foo");
    assert_eq!(ok("\tBasic Zm9vOmJhcg==\t").0, b"foo");
}

#[test]
fn one_or_more_spaces_separate_scheme_and_token() {
    assert_eq!(ok("Basic  Zm9vOmJhcg==").0, b"foo");
    assert!(matches!(
        err(b"Basic\tZm9vOmJhcg=="),
        BasicAuthError::NotBasic | BasicAuthError::Malformed
    ));
}

#[test]
fn other_schemes_and_empty_credentials_are_refused() {
    assert_eq!(err(b"Bearer abc.def.ghi"), BasicAuthError::NotBasic);
    assert_eq!(err(b"Digest username=\"x\""), BasicAuthError::NotBasic);
    assert_eq!(err(b""), BasicAuthError::NotBasic);
    assert_eq!(err(b"Basic"), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic "), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic    "), BasicAuthError::Malformed);
}

#[test]
fn missing_colon_or_empty_user_is_refused() {
    // "foo" has no colon.
    assert_eq!(err(b"Basic Zm9v"), BasicAuthError::Malformed);
    // ":x" has an empty user-id.
    assert_eq!(err(b"Basic Ong="), BasicAuthError::Malformed);
}

#[test]
fn non_canonical_padding_is_refused() {
    // Missing padding.
    assert_eq!(err(b"Basic Zm9vOmJhcg"), BasicAuthError::Malformed);
    // "a:" is "YTo="; "YTp=" has non-zero trailing bits.
    assert_eq!(err(b"Basic YTp="), BasicAuthError::Malformed);
    // Padding in the wrong place or doubled.
    assert_eq!(err(b"Basic =Zm9v"), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic Zg==Zg=="), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic Zm9=YmFy"), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic Zm9vOmJh=g"), BasicAuthError::Malformed);
}

#[test]
fn whitespace_inside_base64_is_refused() {
    assert_eq!(err(b"Basic Zm9v OmJhcg=="), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic Zm9v\tOmJhcg=="), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic Zm9vOmJhcg==\r"), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic Zm9vOmJh\ncg=="), BasicAuthError::Malformed);
}

#[test]
fn url_safe_or_foreign_alphabet_is_refused() {
    // '-' and '_' are base64url, not RFC 4648 standard.
    assert_eq!(err(b"Basic Pz8_Pz8-"), BasicAuthError::Malformed);
    assert_eq!(err(b"Basic Zm9v*mJhcg=="), BasicAuthError::Malformed);
}

#[test]
fn password_bytes_need_not_be_utf8() {
    let c = parse_basic(b"Basic dTr//g==").unwrap();
    assert_eq!(c.user(), b"u");
    assert_eq!(c.password(), &[0xff, 0xfe]);
}

#[test]
fn nul_bytes_in_credentials_are_refused() {
    let user_nul = format!("Basic {}", encode(b"u\0ser:pass"));
    assert_eq!(err(user_nul.as_bytes()), BasicAuthError::Malformed);
    let pass_nul = format!("Basic {}", encode(b"user:pa\0ss"));
    assert_eq!(err(pass_nul.as_bytes()), BasicAuthError::Malformed);
}

fn encode(input: &[u8]) -> String {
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
fn decoded_length_is_bounded_at_4_kib() {
    // "u:" + 4094 bytes = exactly 4096 decoded bytes: accepted.
    let mut at_limit = b"u:".to_vec();
    at_limit.resize(4096, b'x');
    let header = format!("Basic {}", encode(&at_limit));
    assert_eq!(
        parse_basic(header.as_bytes()).unwrap().password().len(),
        4094
    );

    // One more byte: refused.
    let mut over = b"u:".to_vec();
    over.resize(4097, b'x');
    let header = format!("Basic {}", encode(&over));
    assert_eq!(err(header.as_bytes()), BasicAuthError::TooLong);
}

#[test]
fn huge_header_is_refused_without_decoding() {
    let header = format!("Basic {}", "A".repeat(1 << 20));
    assert_eq!(err(header.as_bytes()), BasicAuthError::TooLong);
}
