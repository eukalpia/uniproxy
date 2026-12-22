//! HTTP dates as the cache wants them: whole seconds since 1970, and only the IMF-fixdate
//! form. The obsolete RFC 850 and asctime forms are rejected. Callers treat a rejected date
//! conservatively (see `docs/learn/19-cache.md`).

/// Parses an IMF-fixdate such as `Sun, 06 Nov 1994 08:49:37 GMT` into UNIX seconds.
///
/// Dates before 1970 and dates that do not exist (31 February) are rejected.
pub fn parse_http_date(value: &[u8]) -> Option<u64> {
    uniproxy_time::parse_imf_fixdate(value).and_then(|secs| u64::try_from(secs).ok())
}

/// Formats UNIX seconds as an IMF-fixdate.
pub fn format_http_date(secs: u64) -> String {
    uniproxy_time::http_date(i64::try_from(secs).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_rfc_example() {
        // RFC 9110 section 5.6.7 example: 06 Nov 1994 08:49:37 GMT.
        assert_eq!(
            parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
    }

    #[test]
    fn parses_the_test_clock_origin() {
        assert_eq!(
            parse_http_date(b"Tue, 14 Nov 2023 22:13:20 GMT"),
            Some(1_700_000_000)
        );
    }

    #[test]
    fn format_and_parse_round_trip() {
        for secs in [
            0u64,
            1,
            86_399,
            951_782_400,
            1_700_000_000,
            2_147_483_647,
            4_102_444_800,
        ] {
            assert_eq!(
                parse_http_date(format_http_date(secs).as_bytes()),
                Some(secs)
            );
        }
    }

    #[test]
    fn format_matches_the_imf_fixdate_layout() {
        assert_eq!(
            format_http_date(784_111_777),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
    }

    #[test]
    fn rejects_other_formats_and_garbage() {
        for bad in [
            &b""[..],
            b"0",
            b"yesterday",
            b"Sunday, 06-Nov-94 08:49:37 GMT",
            b"Sun Nov  6 08:49:37 1994",
            b"Sun, 31 Feb 1994 08:49:37 GMT",
            b"Sun, 06 Nov 1994 25:00:00 GMT",
            b"Sun, 06 Nov 1994 08:49:37 PST",
            b"Sun, 06 Nov 1969 08:49:37 GMT",
        ] {
            assert_eq!(
                parse_http_date(bad),
                None,
                "{:?} must be rejected",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
