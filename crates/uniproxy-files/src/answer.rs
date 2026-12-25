//! The answer to a GET or HEAD for a file: status, headers and the bytes of the file that go in
//! the body. It writes nothing. The caller writes `Content-Length` from `len`, and leaves the
//! body out for HEAD.

use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;

use uniproxy_time::http_date;

use crate::coding::Coding;
use crate::conditions::{self, Verdict};
use crate::fields;
use crate::multipart;
use crate::ranges::{self, Wanted};
use crate::validator::Validator;

/// What is known about the file the request names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found<'a> {
    pub len: u64,
    /// Modification time, unix seconds.
    pub modified: i64,
    /// The sub-second part of the modification time. It only makes the ETag finer.
    pub nanos: u32,
    pub content_type: Option<&'a str>,
    /// The precompressed variant that is served, if any.
    pub coding: Option<Coding>,
    /// A variant could have been chosen: the answer carries `Vary: Accept-Encoding`.
    pub varies: bool,
}

/// The request's header fields, names in any case.
#[derive(Debug, Clone)]
pub struct Asked<'a, I>
where
    I: Iterator<Item = (&'a [u8], &'a [u8])> + Clone,
{
    pub headers: I,
    /// The method is HEAD: a range is for GET alone (RFC 9110 14.2).
    pub head: bool,
}

/// The body that goes with the status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// No body: 304, 412, 416.
    Nothing,
    /// One stretch of the file: the whole file (200), or a single range (206).
    Stretch { from: u64, len: u64 },
    /// `multipart/byteranges` (206).
    Parts(Vec<Part>),
}

/// A piece of a multipart body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Text(Vec<u8>),
    Stretch { from: u64, len: u64 },
}

/// The status, the headers and the body of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    /// Bytes of the body. `Content-Length` is this number.
    pub len: u64,
    pub content: Content,
}

/// The answer to a GET or HEAD for the file.
pub fn answer<'a, I>(asked: &Asked<'a, I>, found: &Found<'_>) -> Answer
where
    I: Iterator<Item = (&'a [u8], &'a [u8])> + Clone,
{
    let tag = Validator::of(found);
    match conditions::evaluate(asked.headers.clone(), found.modified, &tag) {
        Verdict::Failed => return bare(412, found, &tag),
        Verdict::NotModified => return bare(304, found, &tag),
        Verdict::Proceed => {}
    }
    // The Range field counts only when If-Range (if present) holds.
    let wanted = if !asked.head && conditions::if_range_holds(asked.headers.clone(), found.modified, &tag) {
        ranges::wanted(fields::values(asked.headers.clone(), b"range"), found.len)
    } else {
        Wanted::Whole
    };
    match wanted {
        Wanted::Whole => whole(found, &tag),
        Wanted::Unsatisfiable => unsatisfiable(found, &tag),
        Wanted::Ranges(list) => match list.as_slice() {
            [(from, to)] => single(found, &tag, *from, *to),
            _ => several(found, &tag, &list),
        },
    }
}

fn file_type<'a>(found: &Found<'a>) -> &'a str {
    found.content_type.unwrap_or("application/octet-stream")
}

fn whole(found: &Found<'_>, tag: &Validator) -> Answer {
    Answer {
        status: 200,
        headers: representation(found, tag, file_type(found)),
        len: found.len,
        content: Content::Stretch { from: 0, len: found.len },
    }
}

fn single(found: &Found<'_>, tag: &Validator, from: u64, to: u64) -> Answer {
    let len = to.saturating_sub(from).saturating_add(1);
    let mut headers = representation(found, tag, file_type(found));
    headers.push(("Content-Range", format!("bytes {from}-{to}/{}", found.len)));
    Answer {
        status: 206,
        headers,
        len,
        content: Content::Stretch { from, len },
    }
}

fn several(found: &Found<'_>, tag: &Validator, list: &[(u64, u64)]) -> Answer {
    let boundary = boundary(tag);
    let (parts, len) = multipart::build(list, found.len, &boundary, file_type(found));
    let content_type = format!("multipart/byteranges; boundary={boundary}");
    Answer {
        status: 206,
        headers: representation(found, tag, &content_type),
        len,
        content: Content::Parts(parts),
    }
}

/// The same for the same file. Nobody can know it before he has got it, so no file has it inside: a new
/// file has another one.
fn boundary(tag: &Validator) -> String {
    static KEYS: LazyLock<[RandomState; 2]> = LazyLock::new(Default::default);
    let [a, b] = KEYS.each_ref().map(|key| key.hash_one(&tag.inner));
    format!("uniproxy-{a:016x}{b:016x}")
}

fn unsatisfiable(found: &Found<'_>, tag: &Validator) -> Answer {
    let mut headers = validators(found, tag);
    headers.push(("Accept-Ranges", "bytes".to_owned()));
    headers.push(("Content-Range", format!("bytes */{}", found.len)));
    Answer {
        status: 416,
        headers,
        len: 0,
        content: Content::Nothing,
    }
}

/// 304 and 412: no body and no representation headers.
fn bare(status: u16, found: &Found<'_>, tag: &Validator) -> Answer {
    Answer {
        status,
        headers: validators(found, tag),
        len: 0,
        content: Content::Nothing,
    }
}

/// The validators, with `Vary` when the variant was chosen by `Accept-Encoding`.
fn validators(found: &Found<'_>, tag: &Validator) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("ETag", tag.etag()),
        ("Last-Modified", http_date(found.modified)),
    ];
    if found.varies {
        headers.push(("Vary", "Accept-Encoding".to_owned()));
    }
    headers
}

/// The headers of a 200 or 206 body.
fn representation(found: &Found<'_>, tag: &Validator, content_type: &str) -> Vec<(&'static str, String)> {
    let mut headers = validators(found, tag);
    if let Some(coding) = found.coding {
        headers.push(("Content-Encoding", coding.token().to_owned()));
    }
    headers.push(("Content-Type", content_type.to_owned()));
    headers.push(("X-Content-Type-Options", "nosniff".to_owned()));
    headers.push(("Accept-Ranges", "bytes".to_owned()));
    headers
}
