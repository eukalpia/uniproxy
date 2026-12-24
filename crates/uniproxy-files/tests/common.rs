//! Helpers shared by the tests: a request from a list of header fields, and a file.

use uniproxy_files::{Asked, Coding, Content, Found, Part};

/// The header fields of a request, as the caller would hand them over.
pub type Fields<'a> = std::iter::Copied<std::slice::Iter<'a, (&'a [u8], &'a [u8])>>;

/// A request whose header fields are the given pairs, in order.
pub fn asked<'a>(fields: &'a [(&'a [u8], &'a [u8])]) -> Asked<'a, Fields<'a>> {
    Asked { headers: fields.iter().copied(), head: false }
}

/// A file of `len` bytes modified at 1994-11-06 08:49:37 GMT.
pub fn found(len: u64, coding: Option<Coding>) -> Found<'static> {
    Found {
        len,
        modified: 784_111_777,
        nanos: 0,
        content_type: Some("text/plain; charset=utf-8"),
        coding,
        varies: coding.is_some(),
    }
}

/// The bytes of a body, read from `file` the way a sender would. Used to check the length
/// and the ranges of a multipart answer against the file.
pub fn body(content: &Content, file: &[u8]) -> Vec<u8> {
    match content {
        Content::Nothing => Vec::new(),
        Content::Stretch { from, len } => slice(file, *from, *len),
        Content::Parts(parts) => parts
            .iter()
            .flat_map(|p| match p {
                Part::Text(t) => t.clone(),
                Part::Stretch { from, len } => slice(file, *from, *len),
            })
            .collect(),
    }
}

fn slice(file: &[u8], from: u64, len: u64) -> Vec<u8> {
    let from = usize::try_from(from).unwrap_or(usize::MAX);
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    file.get(from..from.saturating_add(len)).unwrap_or(&[]).to_vec()
}

/// The value of a header of an answer, if it has one.
pub fn header<'a>(headers: &'a [(&'static str, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str())
}
