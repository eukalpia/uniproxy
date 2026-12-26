//! One spelling of a path, for the choice of the route.
//!
//! A server may take `//admin`, `/%61dmin` and `/admin;x=1` for `/admin`. If the proxy did not, the
//! route that protects `/admin` could be walked around. So routes are compared with the path as the
//! most forgiving server reads it; the server gets the path as it came. What has two readings that
//! differ in the directory (`..`, an encoded `/`) has no spelling at all: the HTTP layer answers 400.

use std::borrow::Cow;

/// Whether servers may disagree on what the path means:
/// - a segment `.` or `..`, also with parameters (`..;` for Tomcat);
/// - `%2e`, `%2f`, `%5c`, `%00` in any case (encoded `.`, `/`, `\` and NUL);
/// - raw NUL, `\` and `#`;
/// - ASCII in more bytes of UTF-8 than it takes (`C0 AF` for `/`), raw or encoded, and `%uXXXX`.
pub fn is_suspicious_path(path: &[u8]) -> bool {
    !is_plain(path) && walk(path, |_| ()).is_none()
}

/// The path in its one spelling. `None`: it is suspicious ([`is_suspicious_path`]).
/// - Several slashes are one.
/// - The parameters of a segment (`;` and what follows) are gone, also behind an encoded `;`: there are
///   servers that decode first.
/// - Letters, digits, `-`, `_` and `~` stand as they are; bytes that are not ASCII, what is encoded
///   besides, and a `%` that encodes nothing, as `%XX` with capitals.
pub fn plain_path(path: &[u8]) -> Option<Cow<'_, [u8]>> {
    if is_plain(path) {
        return Some(Cow::Borrowed(path));
    }
    let mut plain = Vec::with_capacity(path.len());
    walk(path, |b| plain.push(b))?;
    Some(Cow::Owned(plain))
}

/// Whether the path has its one spelling already, as nearly all have.
fn is_plain(path: &[u8]) -> bool {
    let is_odd = |b: u8| matches!(b, b'%' | b';' | b'\\' | b'#') | (b <= b' ') | (b >= 0x7f);
    !path.iter().fold(false, |odd, b| odd | is_odd(*b)) && !path.starts_with(b".") && !path.windows(2).any(|two| matches!(two, b"//" | b"/."))
}

fn walk(path: &[u8], mut put: impl FnMut(u8)) -> Option<()> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut at = 0;
    let mut segment = Segment::default();
    let mut in_parameters = false;
    // The last two bytes, decoded.
    let mut before = [0; 2];
    let mut after_slash = false;
    while at < path.len() {
        let escaped = escape(&path[at..])?;
        let b = escaped.unwrap_or(path[at]);
        at += if escaped.is_some() { 3 } else { 1 };
        if is_too_long(before, b) {
            return None;
        }
        before = [before[1], b];
        match (b, escaped.is_some()) {
            (0x00..=0x1f | 0x7f, false) | (0 | b'\\', _) | (b'.' | b'/', true) | (b'#', false) => return None,
            (b'/', false) => {
                segment.end()?;
                in_parameters = false;
                if !after_slash {
                    put(b'/');
                }
                after_slash = true;
                continue;
            }
            (b';', _) => {
                segment.end()?;
                in_parameters = true;
            }
            _ => {}
        }
        if in_parameters {
            continue;
        }
        after_slash = false;
        segment.take(b);
        let stands = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~') || escaped.is_none() && b != b'%' && b.is_ascii_graphic();
        if stands {
            put(b);
        } else {
            [b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]].into_iter().for_each(&mut put);
        }
    }
    segment.end()
}

/// The byte that an escape at the beginning of `rest` stands for. `Some(None)`: there is no escape (a
/// `%` alone is only a `%`). `None`: one that some servers know, and others do not.
fn escape(rest: &[u8]) -> Option<Option<u8>> {
    let hex = |b: &u8| (*b as char).to_digit(16).map(|d| d as u8);
    match rest {
        [b'%', b'u' | b'U', code @ ..] if code.len() >= 4 && code[..4].iter().all(u8::is_ascii_hexdigit) => None,
        [b'%', high, low, ..] => Some(hex(high).zip(hex(low)).map(|(high, low)| high << 4 | low)),
        _ => Some(None),
    }
}

/// Whether `b` after the bytes `before` is of a character in more bytes of UTF-8 than it takes. (The
/// first bytes alone say nothing: they are letters in other encodings.)
fn is_too_long(before: [u8; 2], b: u8) -> bool {
    let follows = |b: u8| (0x80..0xc0).contains(&b);
    match before {
        [_, 0xc0 | 0xc1 | 0xf8..=0xfd] => follows(b),
        [0xe0, 0x80..=0x9f] | [0xf0, 0x80..=0x8f] => follows(b),
        _ => false,
    }
}

/// What a segment has been so far, up to its parameters.
#[derive(Default)]
struct Segment {
    len: usize,
    dots: usize,
}

impl Segment {
    fn take(&mut self, b: u8) {
        self.len += 1;
        self.dots += usize::from(b == b'.');
    }

    /// `None`: it is `.` or `..`.
    fn end(&mut self) -> Option<()> {
        let was = std::mem::take(self);
        (was.dots == 0 || was.dots != was.len || was.len > 2).then_some(())
    }
}
