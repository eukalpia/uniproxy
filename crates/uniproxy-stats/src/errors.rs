//! The last bad request and the last bad response that each proxy saw, for `show errors`.
//!
//! A protocol error is rare, so the store is one process-wide list behind a mutex that is taken
//! only when something is bad. Each (proxy, side) keeps one entry, the latest; its bytes are
//! cut to [`KEPT`], and the list has at most [`KEYS`] entries, so a client that sends bad
//! requests all day cannot grow it.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

/// Bytes of the bad message kept.
pub const KEPT: usize = 16 * 1024;
/// Entries kept: proxies times two sides. Names come from the configuration, so this is
/// generous; a new name beyond it is not kept.
const KEYS: usize = 512;
/// Longest reason and client text kept.
const TEXT: usize = 256;

/// Which message of the exchange was bad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The request from the client.
    Request,
    /// The response from the server.
    Response,
}

/// One bad message as it was when it was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenError {
    /// Milliseconds since the epoch.
    pub at_ms: u64,
    /// The proxy that refused it.
    pub proxy: String,
    /// Whether the request or the response was bad.
    pub side: Side,
    /// What is wrong, as the parser says it.
    pub reason: String,
    /// The client address.
    pub client: String,
    /// The server the response came from, where there is one.
    pub server: Option<String>,
    /// Length of the whole message, which may be longer than `data`.
    pub length: usize,
    /// Where the line begins that is wrong, as an offset into the message.
    pub position: usize,
    /// The first [`KEPT`] bytes of the message.
    pub data: Vec<u8>,
}

/// What is wrong with a message, for [`record`].
#[derive(Debug)]
pub struct Bad<'a> {
    /// As it came.
    pub message: &'a [u8],
    /// Where the line begins that is wrong.
    pub position: usize,
    /// What is wrong, as the parser says it.
    pub reason: String,
    /// The client address.
    pub client: String,
    /// The server the response came from.
    pub server: Option<String>,
}

static SEEN: Mutex<Vec<SeenError>> = Mutex::new(Vec::new());

/// The shortest time between two messages that are kept, in milliseconds. Who sends nothing but
/// bad ones must not make the proxy do more for them than for good ones.
const PAUSE_MS: u64 = 10;
static KEPT_AT_MS: AtomicU64 = AtomicU64::new(0);

/// Keeps a bad message of `proxy` as its latest one on `side`. `bad` is asked for it only when it
/// will be kept: under a flood that is a hundred times a second.
pub fn record<'a>(proxy: &str, side: Side, bad: impl FnOnce() -> Bad<'a>) {
    let at_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    let last = KEPT_AT_MS.load(Relaxed);
    // A clock that was set back must not end this for good.
    let too_soon = at_ms >= last && at_ms - last < PAUSE_MS;
    if too_soon || KEPT_AT_MS.compare_exchange(last, at_ms, Relaxed, Relaxed).is_err() {
        return;
    }
    let bad = bad();
    let entry = SeenError {
        at_ms,
        proxy: cut(proxy),
        side,
        reason: cut(&bad.reason),
        client: cut(&bad.client),
        server: bad.server.as_deref().map(cut),
        length: bad.message.len(),
        position: bad.position,
        data: hidden(&bad.message[..bad.message.len().min(KEPT)]),
    };
    let Ok(mut seen) = SEEN.lock() else { return };
    let full = seen.len() >= KEYS;
    match seen.iter_mut().find(|e| e.proxy == entry.proxy && e.side == side) {
        Some(old) => *old = entry,
        None if !full => seen.push(entry),
        None => {}
    }
}

/// Every kept error, in the order they were first kept.
pub fn all() -> Vec<SeenError> {
    SEEN.lock().map(|s| s.clone()).unwrap_or_default()
}

/// A copy of `bytes` in which the values of credential headers are stars, also where the message is
/// bad: a blank before the name or the colon, no colon, a value that goes on in the next line. The length
/// stays the same, so the positions in the dump stay right.
fn hidden(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let mut secret = false;
    for line in out.split_mut(|&b| b == b'\n') {
        // The CR of a CRLF ends the line. Any other CR is not a line end for the parser, so the
        // text after it may still be the value of a credential header: such a line is starred
        // from its first colon.
        let end = if line.last() == Some(&b'\r') { line.len() - 1 } else { line.len() };
        let line = &mut line[..end];
        let bare_cr = line.contains(&b'\r');
        let Some(first) = line.first() else { continue };
        let goes_on = matches!(first, b' ' | b'\t');
        let value = match (credentials_at(line), line.iter().position(|&b| b == b':')) {
            _ if goes_on && secret => 0,
            (Some(at), _) => {
                secret = true;
                at
            }
            (None, Some(colon)) if !goes_on => {
                secret = false;
                colon + 1
            }
            // Not a header of its own: the rest of the value that the line before it had.
            _ => 0,
        };
        if secret || bare_cr {
            line[value..].fill(b'*');
        }
    }
    out
}

/// Where the value begins in a line that starts with the name of a credential header, whatever else is wrong
/// with the line.
fn credentials_at(line: &[u8]) -> Option<usize> {
    let in_name = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let from = line.iter().position(in_name)?;
    let end = line[from..].iter().position(|b| !in_name(b)).map_or(line.len(), |len| from + len);
    if !SECRET_HEADERS.iter().any(|h| line[from..end].eq_ignore_ascii_case(h.as_bytes())) {
        return None;
    }
    let blanks = line[end..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    Some(if line.get(end + blanks) == Some(&b':') { end + blanks + 1 } else { end })
}

/// Headers whose values are never shown.
const SECRET_HEADERS: [&str; 4] = ["authorization", "proxy-authorization", "cookie", "set-cookie"];

fn cut(text: &str) -> String {
    let mut end = text.len().min(TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_headers_are_starred_and_positions_do_not_move() {
        let stars = |message: &str| String::from_utf8(hidden(message.as_bytes())).unwrap();
        let shown = stars("GET / HTTP/1.1\r\nCookie: sid=abc\r\nAuthorization: Bearer xyz\r\nHost: a\r\n");
        assert_eq!(shown, "GET / HTTP/1.1\r\nCookie:********\r\nAuthorization:***********\r\nHost: a\r\n");
        // What makes the message bad does not uncover them.
        assert_eq!(stars("cookie : a=1\r\nX: y"), "cookie :****\r\nX: y");
        assert_eq!(stars("Authorization: Basic\r\n c2VjcmV0\r\nX: y"), "Authorization:******\r\n*********\r\nX: y");
        assert_eq!(stars("Cookie: a\nX: y"), "Cookie:**\nX: y");
        assert_eq!(stars("Cookie: a\rb\r\nX: y"), "Cookie:****\r\nX: y");
        // The text after a bare CR is a value of the header that has come before it, not a
        // header of its own.
        assert_eq!(stars("Authorization: Basic c2VjcmV0\rX-Other: 1\r\nHost: a\r\n"), "Authorization:**************************\r\nHost: a\r\n");
    }

    /// Whoever writes a message badly has a password in it all the same.
    #[test]
    fn a_credential_header_is_known_in_a_line_that_is_none() {
        let stars = |message: &str| String::from_utf8(hidden(message.as_bytes())).unwrap();
        // It looks like the rest of the line before.
        assert_eq!(stars("Host: a\r\n Authorization: Bearer xyz\r\nX: y"), "Host: a\r\n Authorization:***********\r\nX: y");
        assert_eq!(stars("\tCookie: a=1\r\n b=2\r\nX: y"), "\tCookie:****\r\n****\r\nX: y");
        assert_eq!(stars("Cookie: a=1\r\n Host: b\r\nX: y"), "Cookie:****\r\n********\r\nX: y", "still the value");
        // Signs around the name, or no colon behind it.
        assert_eq!(stars("\u{b}Cookie: a=1\r\nX: y"), "\u{b}Cookie:****\r\nX: y");
        assert_eq!(stars("\"Cookie\": a=1\r\nX: y"), "\"Cookie******\r\nX: y");
        assert_eq!(stars("Authorization Basic YTpi\r\nX: y"), "Authorization***********\r\nX: y");
        assert_eq!(stars("Authorization=Basic a:b\r\nX: y"), "Authorization**********\r\nX: y");
        // Others are shown as they are.
        for plain in ["Host: a\r\n X-Other: b\r\n", "Cookies: 1\r\nCookie-Consent: yes\r\n", "X-Cookie: 1\r\n", "GET /cookie: HTTP/1.1\r\n"] {
            assert_eq!(stars(plain), plain);
        }
    }

    #[test]
    fn the_latest_bad_message_per_side_is_kept_and_cut_and_a_flood_is_not() {
        let big = vec![b'a'; KEPT + 10];
        let keep = |side, message: &[u8], reason: &str| {
            std::thread::sleep(std::time::Duration::from_millis(PAUSE_MS + 1));
            record("site", side, || Bad { message, position: 3, reason: reason.into(), client: "10.0.0.1".into(), server: None });
        };
        let kept = |side| all().into_iter().filter(|e| e.proxy == "site" && e.side == side).collect::<Vec<_>>();
        keep(Side::Request, &big, "bad");
        assert_eq!((kept(Side::Request)[0].data.len(), kept(Side::Request)[0].length), (KEPT, KEPT + 10));
        keep(Side::Request, b"new", "newer");
        record("site", Side::Request, || panic!("too soon after the last one"));
        assert_eq!((kept(Side::Request).len(), kept(Side::Request)[0].reason.as_str()), (1, "newer"));
        keep(Side::Response, b"r", "r");
        assert_eq!((kept(Side::Request).len(), kept(Side::Response).len()), (1, 1));
    }
}
