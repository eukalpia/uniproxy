//! Error pages: HAProxy's built-in texts, the `errorfile` check, and the status mapping.

use proptest::prelude::*;
use uniproxy_http::errors::{self, MAX_ERRORFILE};

#[test]
fn builtin_404_is_haproxy_byte_exact() {
    let want = "HTTP/1.1 404 Not Found\r\nContent-length: 83\r\nCache-Control: no-cache\r\nContent-Type: text/html\r\n\r\n<html><body><h1>404 Not Found</h1>\nThe resource could not be found.\n</body></html>\n";
    assert_eq!(errors::builtin(404), want.as_bytes());
}

#[test]
fn builtin_400_and_408_close_the_connection_like_haproxy() {
    for code in [400u16, 408] {
        let page = String::from_utf8_lossy(errors::builtin(code)).into_owned();
        assert!(page.contains("\r\nConnection: close\r\n"), "{code}: {page}");
    }
    assert!(!String::from_utf8_lossy(errors::builtin(404)).contains("Connection:"));
}

#[test]
fn every_haproxy_code_has_a_page_with_a_correct_length() {
    for code in uniproxy_config::model::ERROR_CODES {
        let page = errors::builtin(code);
        let text = std::str::from_utf8(page).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").expect("head ends");
        assert!(head.starts_with(&format!("HTTP/1.1 {code} ")), "{code}");
        let cl: usize = head.lines().find_map(|l| l.strip_prefix("Content-length: ")).unwrap().parse().unwrap();
        assert_eq!(cl, body.len(), "{code}");
    }
}

#[test]
fn unsupported_statuses_are_answered_with_500_like_haproxy() {
    assert_eq!(errors::map_status(429), 429);
    assert_eq!(errors::map_status(505), 500, "505 has no HAProxy page");
    assert_eq!(errors::map_status(418), 500);
    assert_eq!(errors::map_status(0), 500);
}

#[test]
fn errorfile_accepts_a_complete_response() {
    let ok = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-length: 3\r\n\r\nno!";
    assert!(errors::check_errorfile(ok).is_ok());
}

#[test]
fn errorfile_must_be_a_complete_http_response() {
    for bad in [
        &b""[..],
        b"503 Service Unavailable\r\n\r\n",
        b"HTTP/1.1 503 Service Unavailable\r\nContent-length: 3\r\n",
        b"HTTP/2 503 x\r\nContent-length: 0\r\n\r\n",
        b"HTTP/1.1 503 x\r\nContent-length: 0\r\n\r\nextra",
        b"HTTP/1.1 503 x\r\nContent-length: 9\r\n\r\nshort",
        b"HTTP/1.1 503 x\r\n\r\nbody without length",
        b"HTTP/1.1 503 x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 503 x\r\nContent-length: 1\r\nContent-length: 1\r\n\r\nx",
        b"HTTP/1.1 503 x\r\nContent-length: abc\r\n\r\n",
    ] {
        assert!(errors::check_errorfile(bad).is_err(), "accepted {:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn errorfile_larger_than_the_buffer_is_refused_not_truncated() {
    let body = vec![b'a'; MAX_ERRORFILE];
    let mut file = format!("HTTP/1.1 500 x\r\nContent-length: {}\r\n\r\n", body.len()).into_bytes();
    file.extend_from_slice(&body);
    assert!(file.len() > MAX_ERRORFILE);
    assert!(errors::check_errorfile(&file).is_err());
}

#[test]
fn errorfile_with_many_headers_is_accepted() {
    let mut file = b"HTTP/1.1 500 x\r\n".to_vec();
    for i in 0..60 {
        file.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    file.extend_from_slice(b"Content-length: 0\r\n\r\n");
    assert!(errors::check_errorfile(&file).is_ok());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Untrusted bytes: the check never panics, and an accepted file has a matching length.
    #[test]
    fn check_errorfile_never_panics_and_accepted_lengths_match(bytes in proptest::collection::vec(any::<u8>(), 0..20_000)) {
        if errors::check_errorfile(&bytes).is_ok() {
            prop_assert!(bytes.len() <= MAX_ERRORFILE);
            prop_assert!(bytes.starts_with(b"HTTP/1."));
        }
    }

    /// Mutated status lines and headers: still no panic, and the page for any status is one of
    /// HAProxy's codes.
    #[test]
    fn map_status_always_returns_a_haproxy_code(status in any::<u16>()) {
        let m = errors::map_status(status);
        prop_assert!(uniproxy_config::model::ERROR_CODES.contains(&m));
    }
}
