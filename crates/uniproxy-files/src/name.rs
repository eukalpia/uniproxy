//! Which file a request path names. A file is served only in its canonical spelling. Any other
//! spelling of the same path gets a redirect to the canonical one, so that the request rules
//! see the same path that the file layer opens.
//!
//! Every byte of a name has one canonical spelling: itself, if it is a `pchar` of RFC 3986
//! (letters, digits, `-._~!$&'()*+,;=:@`), else `%XX` with capital digits.

use std::borrow::Cow;

/// Switches that change which names are served.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// Serve names that begin with a dot. Off by default: `.git` and `.env` are almost never
    /// meant for the web. `.well-known` is served either way.
    pub hidden: bool,
}

/// The answer for a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named<'a> {
    /// The path is canonical. `file`: relative to the root, percent-decoded, no leading '/',
    /// no empty, "." or ".." segment; empty for the root itself. `dir`: the path ends with '/'.
    File { file: Cow<'a, [u8]>, dir: bool },
    /// Another spelling of `path`, which is canonical and begins with exactly one '/'.
    Elsewhere(Vec<u8>),
    /// Never served.
    NotFound,
}

/// `path` is the path of the request target as it came, without '?' and the query.
pub fn name(path: &[u8], options: Options) -> Named<'_> {
    if path.first() != Some(&b'/') {
        return Named::NotFound;
    }
    // Most paths need no work: no escape, no segment to resolve. Nothing is copied for them.
    if !path.contains(&b'%')
        && let Some((body, dir)) = plain(path, options)
    {
        return Named::File { file: Cow::Borrowed(body), dir };
    }
    slow(path, options)
}

/// The file name and the directory flag of a path that is canonical as it stands. `None`
/// sends the path to the full walk, which also decides NotFound.
fn plain(path: &[u8], options: Options) -> Option<(&[u8], bool)> {
    let rest = path.get(1..)?;
    if rest.is_empty() {
        return Some((&[], true));
    }
    let (body, dir) = match rest.split_last() {
        Some((&b'/', body)) => (body, true),
        _ => (rest, false),
    };
    // "//" at the start: not canonical.
    if body.is_empty() {
        return None;
    }
    for (i, seg) in body.split(|&b| b == b'/').enumerate() {
        if seg.is_empty() || seg == b"." || seg == b".." || !seg.iter().all(|&b| is_pchar(b)) {
            return None;
        }
        if is_hidden(seg, i == 0, options) {
            return None;
        }
    }
    Some((body, dir))
}

/// The full walk. It resolves dot segments first and judges names afterwards, because a name
/// that a ".." removes is not in the path that is served.
fn slow(path: &[u8], options: Options) -> Named<'_> {
    let Some(rest) = path.get(1..) else {
        return Named::NotFound;
    };
    let count = rest.iter().filter(|&&b| b == b'/').count() + 1;
    let mut walk = Walk::default();
    let mut dir = false;
    for (i, raw) in rest.split(|&b| b == b'/').enumerate() {
        let last = i + 1 == count;
        if raw.is_empty() {
            // A "//" in the middle is dropped. A final '/' makes a directory.
            dir |= last;
            continue;
        }
        if walk.decode(raw).is_none() {
            return Named::NotFound;
        }
        if walk.dec.as_slice() == b"." {
            dir |= last;
            continue;
        }
        if walk.dec.as_slice() == b".." {
            if !walk.pop() {
                // Above the root.
                return Named::NotFound;
            }
            dir |= last;
            continue;
        }
        walk.push();
    }
    // Judged on the resolved names only: a name that a ".." removes is not in the path.
    for (i, seg) in walk.body.split(|&b| b == b'/').enumerate() {
        if is_hidden(seg, i == 0, options) {
            return Named::NotFound;
        }
    }
    if walk.depth == 0 {
        dir = true;
    }
    let mut canon = Vec::with_capacity(path.len());
    canon.push(b'/');
    canon.extend_from_slice(&walk.canon);
    if dir && walk.depth > 0 {
        canon.push(b'/');
    }
    if canon.as_slice() == path {
        Named::File { file: Cow::Owned(walk.body), dir }
    } else {
        Named::Elsewhere(canon)
    }
}

/// The segments of a path being resolved. `body` and `canon` hold the segments joined by '/'
/// (without the leading '/'); `dec` and `spell` hold the segment being read.
#[derive(Default)]
struct Walk {
    /// The file name: decoded segments.
    body: Vec<u8>,
    /// The canonical spelling.
    canon: Vec<u8>,
    depth: usize,
    dec: Vec<u8>,
    spell: Vec<u8>,
}

impl Walk {
    /// Decodes one raw segment, once. `None` when it has an escape that is malformed or
    /// names a byte that is never served.
    fn decode(&mut self, raw: &[u8]) -> Option<()> {
        self.dec.clear();
        self.spell.clear();
        let mut i = 0;
        while let Some(&b) = raw.get(i) {
            let v = if b == b'%' {
                let v = (hex(raw.get(i + 1))? << 4) | hex(raw.get(i + 2))?;
                i += 3;
                v
            } else {
                i += 1;
                b
            };
            // "%2F" and "%5C" would change the segments, so they are not names at all.
            if v == b'/' || v == b'\\' || v < 0x20 || v == 0x7f {
                return None;
            }
            self.dec.push(v);
            if is_pchar(v) {
                self.spell.push(v);
            } else {
                let digit = |d: u8| char::from_digit(u32::from(d), 16).map_or(b'0', |c| c.to_ascii_uppercase() as u8);
                self.spell.extend_from_slice(&[b'%', digit(v >> 4), digit(v & 15)]);
            }
        }
        Some(())
    }

    fn push(&mut self) {
        if self.depth > 0 {
            self.body.push(b'/');
            self.canon.push(b'/');
        }
        self.body.extend_from_slice(&self.dec);
        self.canon.extend_from_slice(&self.spell);
        self.depth += 1;
    }

    /// Removes the last segment. `false` when there is none (the path is above the root).
    fn pop(&mut self) -> bool {
        if self.depth == 0 {
            return false;
        }
        self.depth -= 1;
        cut_last(&mut self.body);
        cut_last(&mut self.canon);
        true
    }
}

/// Drops the last segment of a joined path. Segments never contain '/', so the last '/' is
/// the separator in front of it.
fn cut_last(joined: &mut Vec<u8>) {
    match joined.iter().rposition(|&b| b == b'/') {
        Some(i) => joined.truncate(i),
        None => joined.clear(),
    }
}

/// A name that begins with a dot. `.well-known` is the one exception, and only as the first
/// segment. The caller asks after resolving dot segments.
fn is_hidden(seg: &[u8], first: bool, options: Options) -> bool {
    !options.hidden && seg.first() == Some(&b'.') && !(first && seg == b".well-known")
}

/// Whether a link may lead to `file`, a name like that of [`Named::File`]: what is not served under its
/// own name is not served under another. A name with two dots in front is no secret but the way in
/// which Kubernetes keeps a volume: `index.html` leads to `..data/index.html`.
pub fn may_link_to(file: &[u8], options: Options) -> bool {
    file.split(|&b| b == b'/').enumerate().all(|(i, seg)| seg.starts_with(b"..") || !is_hidden(seg, i == 0, options))
}

/// The bytes that stand for themselves in a segment (RFC 3986 3.3), and are escaped only by those
/// who want to be seen as something else.
fn is_pchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b)
}

fn hex(b: Option<&u8>) -> Option<u8> {
    match *b? {
        d @ b'0'..=b'9' => Some(d - b'0'),
        d @ b'a'..=b'f' => Some(d - b'a' + 10),
        d @ b'A'..=b'F' => Some(d - b'A' + 10),
        _ => None,
    }
}
