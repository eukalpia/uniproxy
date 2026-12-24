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
    // Whether a cache may keep the response, and the cookie with it.
    let (mut response, mut cookie) = [(safe && CACHEABLE_BY_DEFAULT.contains(&status)); 2].into();
    let (mut fresh, mut stale) = (false, false);
    for word in of(b"cache-control").flat_map(words) {
        let is = |name: &[u8]| word.eq_ignore_ascii_case(name);
        let begins = |name: &[u8]| word.get(..name.len()).is_some_and(|start| start.eq_ignore_ascii_case(name));
        let bare_or_with_fields = |name: &[u8]| is(name) || (begins(name) && word[name.len()] == b'=');
        if is(b"public") {
            (response, cookie) = (true, true);
        } else if is(b"max-age=0") {
            stale = true;
        } else if is(b"no-cache=\"set-cookie\"") {
            cookie = false;
        } else if is(b"s-maxage=0") || [&b"private"[..], b"no-cache", b"no-store"].into_iter().any(bare_or_with_fields) {
            (response, cookie) = (false, false);
        } else if begins(b"s-maxage") {
            // It goes before `max-age`, whatever that says.
            (fresh, stale) = (true, false);
        } else if begins(b"max-age") {
            fresh = true;
        }
    }
    // Without a lifetime or a validator no cache keeps it.
    response && cookie && !stale && (fresh || has(b"expires") || has(b"etag") || has(b"last-modified"))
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
    }

    #[test]
    fn a_response_that_is_private_or_unsafe_or_without_cookie_passes() {
        let cookie = h(b"Set-Cookie", b"s=1");
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"private, max-age=60")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"no-cache=\"set-cookie\", max-age=60")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"public, max-age=0")]));
        assert!(!blocks(true, 200, &[cookie, h(b"Cache-Control", b"max-age=60, private=\"a,public,b\"")]));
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
