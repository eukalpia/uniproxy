//! A finished piece of work.

/// The role of a span (`SpanKind` of OTLP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Server = 2,
    Client = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent: Option<[u8; 8]>,
    /// The parent is in another process.
    pub remote_parent: bool,
    /// The W3C trace flags.
    pub flags: u8,
    pub trace_state: Option<String>,
    pub name: String,
    pub kind: Kind,
    /// Nanoseconds since 1970.
    pub start: u64,
    pub end: u64,
    pub attributes: Vec<(&'static str, Value)>,
    /// The status is `ERROR`.
    pub failed: bool,
}

/// `bytes` as text of at most `most` bytes: what is not UTF-8 is replaced, and a character is not
/// cut in two.
pub fn cut(bytes: &[u8], most: usize) -> String {
    let mut text = String::from_utf8_lossy(&bytes[..bytes.len().min(most)]).into_owned();
    if text.len() > most {
        let mut end = most;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::cut;

    #[test]
    fn cut_never_grows_and_keeps_characters_whole() {
        assert_eq!(cut(b"/a/b", 100), "/a/b");
        assert_eq!(cut(b"abcdef", 3), "abc");
        assert_eq!(cut("é€".as_bytes(), 3), "é");
        for most in 0..12 {
            assert!(cut(b"\xff\xfe\xfd\xfc", most).len() <= most);
        }
    }
}
