//! Borrowed views the HTTP layer passes in, and owned parts the cache hands back.

use std::rc::Rc;

/// One header field. Names are stored lowercase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

/// The request as the cache needs it.
///
/// `scheme`, `host` and `target` say which resource it is: a change of it is forgotten in all its
/// scopes. `host` is the **routed** host, the one the proxy uses to pick the backend. Whatever
/// else the server is told, or the choice of the server depends on, belongs to `scope`.
#[derive(Debug, Clone, Copy)]
pub struct RequestView<'a> {
    pub method: &'a [u8],
    pub scheme: &'a [u8],
    pub host: &'a [u8],
    /// Origin-form request target: path and query, exactly as forwarded.
    pub target: &'a [u8],
    /// What else may make another answer of it: only a request of the same scope gets it.
    pub scope: &'a [u8],
    /// `true` for HTTP/1.1 and later. HTTP/1.0 requests are never cached.
    pub version_at_least_1_1: bool,
    /// `true` when the request has a message body. Such requests are never cached.
    pub has_body: bool,
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

/// The origin response head.
#[derive(Debug, Clone, Copy)]
pub struct ResponseView<'a> {
    pub status: u16,
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

/// A response the cache produced, ready to write to the client.
#[derive(Debug, Clone)]
pub struct CachedResponse {
    /// 200 for a hit, 304 for a conditional hit.
    pub status: u16,
    /// Stored headers plus a computed `Content-Length` and `Age`.
    pub headers: Vec<Header>,
    /// `None` for HEAD requests and for 304 responses.
    pub body: Option<Rc<[u8]>>,
    /// The `Age` value sent, in seconds.
    pub age: u64,
}
