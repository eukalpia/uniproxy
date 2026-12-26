//! `option checkcache`: a response that sets a cookie and that a cache may keep would give the cookie
//! to others, so it does not go to the client (`http_check_response_for_cacheability` in http_ana.c).

use uniproxy_h1::Header;

/// The status codes of responses that may be kept without being told so (RFC 9110 15.1).
const CACHEABLE_BY_DEFAULT: [u16; 11] = [200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501];

/// Whether the response has a cookie that a cache may keep. `safe`: the request was one whose response a
/// cache keeps (GET, HEAD, OPTIONS, TRACE).
pub(super) fn blocks(safe: bool, status: u16, headers: &[Header<'_>]) -> bool {
    let of = |name: &'static [u8]| headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value);
    let has = |name| of(name).next().is_some();
    if status < 200 || !has(b"set-cookie") || of(b"pragma").any(|v| v.trim_ascii().eq_ignore_ascii_case(b"no-cache")) {
        return false;
    }
    let mut response = safe && CACHEABLE_BY_DEFAULT.contains(&status);
    let (mut forbidden, mut cookie_hidden) = (false, false);
    let (mut fresh, mut max_age_zero, mut s_maxage_pos) = (false, false, false);
    for word in of(b"cache-control").flat_map(words) {
        let (name, arg) = match word.iter().position(|&b| b == b'=') {
            Some(i) => (word[..i].trim_ascii(), Some(word[i + 1..].trim_ascii())),
            None => (word, None),
        };
        if name.eq_ignore_ascii_case(b"public") {
            response = true;
        } else if name.eq_ignore_ascii_case(b"no-store") {
            forbidden = true;
        } else if name.eq_ignore_ascii_case(b"private") || name.eq_ignore_ascii_case(b"no-cache") {
            match arg {
                None => forbidden = true,
                // Field-scoped `private="x"` / `no-cache="x"` only restricts the named fields
                // (RFC 9111 5.2.2.4, 5.2.2.7), so Set-Cookie stays cacheable unless named.
                Some(fields) => {
                    if names_set_cookie(fields) {
                        cookie_hidden = true;
                    }
                }
            }
        } else if name.eq_ignore_ascii_case(b"s-maxage") {
            if let Some(v) = arg.map(unquote) {
                if v == b"0" {
                    forbidden = true;
                } else if !v.is_empty() {
                    fresh = true;
                    s_maxage_pos = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"max-age")
            && let Some(v) = arg.map(unquote)
        {
            if v == b"0" {
                max_age_zero = true;
            } else if !v.is_empty() {
                fresh = true;
            }
        }
    }
    let stale = max_age_zero && !s_maxage_pos;
    // Without a lifetime or a validator no cache keeps it.
    response && !forbidden && !cookie_hidden && !stale && (fresh || has(b"expires") || has(b"etag") || has(b"last-modified"))
}

fn unquote(v: &[u8]) -> &[u8] {
    v.strip_prefix(b"\"").and_then(|s| s.strip_suffix(b"\"")).unwrap_or(v).trim_ascii()
}

/// Whether a field-scoped directive value (e.g. `"x-foo, Set-Cookie"`) names `set-cookie`.
fn names_set_cookie(raw: &[u8]) -> bool {
    unquote(raw).split(|&b| b == b',').any(|f| f.trim_ascii().eq_ignore_ascii_case(b"set-cookie"))
}

/// The words of a list between commas. A comma in quotes is none.
fn words(list: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut quoted = false;
    list.split(move |&b| {
        quoted ^= b == b'"';
        b == b',' && !quoted
    })
    .map(<[u8]>::trim_ascii)
}

#[cfg(test)]
mod tests {
    use super::blocks;
    use uniproxy_h1::Header;

    fn h<'a>(name: &'a [u8], value: &'a [u8]) -> Header<'a> {
        Header { name, value }
    }

    #[test]
    fn a_cookie_on_a_cacheable_response_is_blocked() {
        let cookie = h(b"Set-Cookie", b"s=1");
        assert!(blocks(true, 200, &[cookie, h(b"Cache-Control", b"public, max-age=60")]));
        assert!(blocks(true, 200, &[cookie, h(b"ETag", b"\"x\"")]));
        assert!(blocks(true, 200, &[cookie, h(b"Cache-Control", b"max-age=0, s-maxage=9")]));
        assert!(blocks(true, 200, &[cookie, h(b"Cache-Control", b"s-maxage=9, max-age=0")]));
        // Field-scoped private / no-cache that do not name Set-Cookie leave the cookie cacheable.
        assert!(blocks(true, 200, &[cookie, h(b"Cache-Control", b"max-age=60, private=\"x-foo\"")]));
        assert!(blocks(true, 200, &[cookie, h(b"Cache-Control", b"max-age=60, no-cache=\"x-foo\"")]));
        assert!(blocks(true, 200, &[cookie, h(b"Cache-Control", b"max-age=60, private=\"a,public,b\"")]));
    }

    #[test]
    fn a_response_that_is_private_or_unsafe_or_without_cookie_passes() {
        let cookie = h(b"Set-Cookie", b"s=1");
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"private, max-age=60")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"private, public, max-age=60")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"no-store, public, max-age=60")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"no-cache=\"set-cookie\", max-age=60")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"no-cache=\"x-foo, Set-Cookie\", max-age=60")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"private=\"x-foo, Set-Cookie\", max-age=60")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"public, max-age=0")]));
        // Quoted `public` inside a field-scoped directive must not make a non-cacheable status cacheable.
        assert!(!blocks(true, 500, &[cookie, h(b"Cache-Control", b"max-age=60, private=\"a,public,b\"")]));
        assert!(!blocks(true, 200, &[cookie, h(b"ETag", b"x"), h(b"Pragma", b"no-cache")]));
        // Unsafe method: nothing makes the response cacheable, but `public` does (http_ana.c sets the
        // flags for it whatever the method).
        assert!(!blocks(false, 200, &[cookie, h(b"Cache-Control", b"max-age=60")]));
        assert!(blocks(false, 200, &[cookie, h(b"Cache-Control", b"public, max-age=60")]));
        assert!(!blocks(true, 200, &[h(b"Cache-Control", b"public, max-age=60")]));
        // A status that is not cacheable by default is not, unless the response says `public`, which
        // is checked after the status (http_ana.c).
        assert!(!blocks(true, 500, &[cookie, h(b"Cache-Control", b"max-age=60")]));
        assert!(blocks(true, 500, &[cookie, h(b"Cache-Control", b"public, max-age=60")]));
    }

    #[test]
    fn a_response_with_neither_freshness_nor_validator_passes() {
        assert!(!blocks(true, 200, &[h(b"Set-Cookie", b"s=1")]));
        assert!(blocks(true, 200, &[h(b"Set-Cookie", b"s=1"), h(b"Expires", b"Thu, 01 Jan 2099 00:00:00 GMT")]));
    }
}
