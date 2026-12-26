//! Reading the one request of a connection.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use uniproxy_h1::{BodyKind, Header, Limits, Method, Status, parse_request, request_body};
use uniproxy_rt::{self as rt, AsyncStream};

const MAX_HEAD: usize = 8 * 1024;
const MAX_BODY: usize = 64 * 1024;

/// `api.max_payload`, once it is set.
static BODY_LIMIT: AtomicUsize = AtomicUsize::new(MAX_BODY);

/// The most bytes that the commands of one request may have (HAProxy `tune.cli.max-payload-size`).
pub(crate) fn limit_body(bytes: usize) {
    BODY_LIMIT.store(bytes, Relaxed);
}

pub(crate) fn body_limit() -> usize {
    BODY_LIMIT.load(Relaxed)
}

/// For the whole request, so that a client which sends it by the byte does not stay.
const TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Request {
    pub(crate) what: What,
    /// `Authorization: Bearer <this>`.
    pub(crate) bearer: Option<Vec<u8>>,
    /// The browser headers that the guard reads; each at most once.
    pub(crate) host: Option<Vec<u8>>,
    pub(crate) origin: Option<Vec<u8>>,
    pub(crate) fetch_site: Option<Vec<u8>>,
    pub(crate) fetch_mode: Option<Vec<u8>>,
}

pub(crate) enum What {
    /// The path, without the query.
    Get(Vec<u8>),
    /// `POST /api`: the commands.
    Commands(String),
    Other,
}

pub(crate) enum Unread {
    /// There is nobody to answer.
    Gone,
    Bad(&'static str),
}

/// `is_operator` says by the head whether the request is of one: a body that is longer than usual is read
/// for nobody else.
pub(crate) async fn read<S: AsyncStream>(s: &S, is_operator: impl Fn(&Request) -> bool) -> Result<Request, Unread> {
    rt::timeout(TIMEOUT, read_all(s, is_operator)).await.unwrap_or(Err(Unread::Gone))
}

async fn read_all<S: AsyncStream>(s: &S, is_operator: impl Fn(&Request) -> bool) -> Result<Request, Unread> {
    let mut data = Vec::new();
    let (request, head, body) = loop {
        receive(s, &mut data).await?;
        if let Some(found) = parse(&data)? {
            break found;
        }
        if data.len() > MAX_HEAD {
            return Err(Unread::Bad("the request head is too large\n"));
        }
    };
    let Some(body) = body else { return Ok(request) };
    if body > MAX_BODY && !is_operator(&request) {
        return Err(Unread::Bad("more than 64 KiB of commands need the token\n"));
    }
    while data.len() < head + body {
        receive(s, &mut data).await?;
    }
    let commands = String::from_utf8(data[head..head + body].to_vec());
    let commands = commands.map_err(|_| Unread::Bad("the commands must be UTF-8 text\n"))?;
    Ok(Request { what: What::Commands(commands), ..request })
}

async fn receive<S: AsyncStream>(s: &S, data: &mut Vec<u8>) -> Result<(), Unread> {
    let (r, buf) = s.recv(rt::buf_pool().get()).await;
    match r {
        Ok(n) if n > 0 => data.extend_from_slice(buf.as_slice()),
        _ => return Err(Unread::Gone),
    }
    Ok(())
}

/// The request in `data`, the length of its head, and for commands that of the body. `None`: the
/// head is not complete.
pub(crate) fn parse(data: &[u8]) -> Result<Option<(Request, usize, Option<usize>)>, Unread> {
    let limits = Limits { max_head_bytes: MAX_HEAD, ..Limits::default() };
    let mut headers = [Header::default(); 101];
    let (request, head) = match parse_request(data, &limits, &mut headers) {
        Ok(Status::Complete { value, head_len }) => (value, head_len),
        Ok(Status::Partial) => return Ok(None),
        Err(_) => return Err(Unread::Bad("bad request\n")),
    };
    let authorization = single(request.headers, b"authorization")?;
    let bearer = authorization.as_deref().and_then(|v| v.strip_prefix(b"Bearer ")).map(<[u8]>::to_vec);
    let host = single(request.headers, b"host")?;
    let origin = single(request.headers, b"origin")?;
    let fetch_site = single(request.headers, b"sec-fetch-site")?;
    let fetch_mode = single(request.headers, b"sec-fetch-mode")?;
    let path = request.target.split(|&b| b == b'?').next().unwrap_or_default();
    let mut commands = None;
    let what = match request.method {
        Method::Get => What::Get(path.to_vec()),
        Method::Post if path == b"/api" => {
            commands = match request_body(&request) {
                Ok(BodyKind::Length(n)) if n <= body_limit() as u64 => Some(n as usize),
                _ => return Err(Unread::Bad("the commands need a Content-Length, up to 64 KiB or `api.max_payload`\n")),
            };
            What::Commands(String::new())
        }
        _ => What::Other,
    };
    Ok(Some((Request { what, bearer, host, origin, fetch_site, fetch_mode }, head, commands)))
}

/// The value of a header that may come once; twice is refused, as a proxy in front might read the
/// other one.
fn single(headers: &[Header], name: &[u8]) -> Result<Option<Vec<u8>>, Unread> {
    let mut found = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    let first = found.next().map(|h| h.value.to_vec());
    if found.next().is_some() {
        return Err(Unread::Bad("a header of the request is sent twice\n"));
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> bool {
        matches!(parse(text.as_bytes()), Err(Unread::Bad(_)))
    }

    #[test]
    fn commands_need_one_length_within_the_limit() {
        let post = |fields: &str| format!("POST /api HTTP/1.1\r\nHost: x\r\n{fields}\r\n");
        let Ok(Some((_, head, Some(5)))) = parse(post("Content-Length: 5\r\n").as_bytes()) else { panic!("refused") };
        assert_eq!(head, post("Content-Length: 5\r\n").len());
        for bad in ["", "Content-Length: 65537\r\n", "Transfer-Encoding: chunked\r\n", "Content-Length: 5\r\nContent-Length: 6\r\n"] {
            assert!(refused(&post(bad)), "{bad}");
        }
    }

    #[test]
    fn a_head_may_come_in_parts_and_the_query_is_not_the_path() {
        let text = b"GET /ui?x=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\n\r\n";
        for n in 0..text.len() {
            assert!(matches!(parse(&text[..n]), Ok(None)), "{n}");
        }
        let Ok(Some((request, _, None))) = parse(text) else { panic!("refused") };
        assert!(matches!(request.what, What::Get(path) if path == b"/ui"));
        assert_eq!(request.bearer.as_deref(), Some(&b"secret"[..]));
    }

    #[test]
    fn a_header_sent_twice_is_refused() {
        assert!(refused("GET /ui HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"));
        assert!(refused("POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n"));
    }
}
