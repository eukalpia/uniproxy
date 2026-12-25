//! What a check sends: an HTTP request (HTTP/1.1 or HTTP/2) and a gRPC health request. The
//! variables, the formats and the server's state are rendered here; the connection is the
//! caller's. Also the verdict on a gRPC reply.

use uniproxy_acl::conv::Scratch;

use super::h2_exchange::{Reply, Request};
use super::vars::CheckCtx;
use super::{Body, HttpProbe, Vars};
use crate::lb::Server;

/// Header fields of a request, names and values.
type Fields = Vec<(Vec<u8>, Vec<u8>)>;

/// The request of an HTTP check, rendered.
pub(super) struct Built {
    pub host: Vec<u8>,
    pub path: Vec<u8>,
    /// The headers of the check (`health.headers`), then `X-Haproxy-Server-State` when asked.
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Option<Vec<u8>>,
}

/// Renders the request of `h` to `server`: the variables of the check run first (they are the
/// run's, so a connection before this one may have set them), then the path, the headers and the
/// body. `known_as` is the Host when the check does not say one.
pub(super) fn build(h: &HttpProbe, server: &Server, known_as: String, state_header: Option<String>, vars: &mut Vars) -> Built {
    let mut scratch = Scratch::default();
    for action in &h.pre {
        action.run(vars, server.name(), &mut scratch);
    }
    let ctx = CheckCtx { vars: &*vars, server: server.name() };
    let mut path = Vec::new();
    match &h.path_fmt {
        Some(f) => f.render(&ctx, &mut scratch, &mut path),
        None => path.extend_from_slice(h.path.as_bytes()),
    }
    let mut host = Vec::new();
    match &h.host {
        Some(f) => f.render(&ctx, &mut scratch, &mut host),
        None => host = known_as.into_bytes(),
    }
    let body = match &h.body {
        None => None,
        Some(Body::Text(t)) => Some(t.clone()),
        Some(Body::Fmt(f)) => {
            let mut out = Vec::new();
            f.render_raw(&ctx, &mut scratch, &mut out);
            Some(out)
        }
    };
    let mut headers = Vec::new();
    for (name, value) in &h.headers {
        // A header value is one line: a rendered newline is escaped, so it cannot split the request.
        let mut v = Vec::new();
        value.render(&ctx, &mut scratch, &mut v);
        headers.push((name.clone(), v));
    }
    if let Some(state) = state_header {
        headers.push(("X-Haproxy-Server-State".to_string(), state.into_bytes()));
    }
    Built { host, path, headers, body }
}

/// The HTTP/1.1 request bytes. HAProxy sends Content-Length for a method with a body and for any
/// body (0 when none), and Connection: close unless a header of the check says the connection.
pub(super) fn http1(h: &HttpProbe, b: &Built) -> Vec<u8> {
    let mut req = Vec::new();
    req.extend_from_slice(format!("{} ", h.method).as_bytes());
    req.extend_from_slice(&b.path);
    req.extend_from_slice(if h.http10 { &b" HTTP/1.0\r\n"[..] } else { &b" HTTP/1.1\r\n"[..] });
    if !h.no_host {
        req.extend_from_slice(b"host: ");
        req.extend_from_slice(&b.host);
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"user-agent: uniproxy-check\r\n");
    for (name, value) in &b.headers {
        req.extend_from_slice(format!("{name}: ").as_bytes());
        req.extend_from_slice(value);
        req.extend_from_slice(b"\r\n");
    }
    let has = |name: &str| b.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
    let bodyless = matches!(h.method.as_str(), "GET" | "OPTIONS" | "HEAD" | "DELETE");
    if (!bodyless || b.body.is_some()) && !has("content-length") {
        let len = b.body.as_ref().map_or(0, |b| b.len());
        req.extend_from_slice(format!("content-length: {len}\r\n").as_bytes());
    }
    if !has("connection") {
        req.extend_from_slice(b"connection: close\r\n");
    }
    req.extend_from_slice(b"\r\n");
    if let Some(body) = &b.body {
        req.extend_from_slice(body);
    }
    req
}

/// The HTTP/2 request of an HTTP check. Connection-specific headers have no place in HTTP/2 and
/// are dropped, as are `host` (it is `:authority`) and the names HTTP/2 does not allow.
pub(super) fn http2<'a>(h: &HttpProbe, b: &'a Built, scheme: &str) -> Request<'a> {
    let mut fields = vec![
        (b":method".to_vec(), h.method.clone().into_bytes()),
        (b":scheme".to_vec(), scheme.as_bytes().to_vec()),
        (b":authority".to_vec(), b.host.clone()),
        (b":path".to_vec(), b.path.clone()),
        (b"user-agent".to_vec(), b"uniproxy-check".to_vec()),
    ];
    for (name, value) in &b.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "host" | "connection" | "transfer-encoding" | "keep-alive" | "upgrade" | "proxy-connection") {
            continue;
        }
        fields.push((lower.into_bytes(), value.clone()));
    }
    Request { fields, body: b.body.as_deref() }
}

/// The gRPC health request for `service` (empty: the whole server): `Check` with a
/// `HealthCheckRequest` of that name, in one gRPC message.
pub(super) fn grpc(service: &str, host: &str, scheme: &str) -> Result<(Fields, Vec<u8>), String> {
    let mut msg = Vec::new();
    if !service.is_empty() {
        // Field 1 (string), length in one byte: the name is at most 127 bytes.
        let len = u8::try_from(service.len()).ok().filter(|l| *l < 128).ok_or("grpc service longer than 127 bytes")?;
        msg.push(0x0a);
        msg.push(len);
        msg.extend_from_slice(service.as_bytes());
    }
    let mut body = vec![0u8];
    body.extend_from_slice(&u32::try_from(msg.len()).map_err(|_| "grpc message too long")?.to_be_bytes());
    body.extend_from_slice(&msg);
    let fields = vec![
        (b":method".to_vec(), b"POST".to_vec()),
        (b":scheme".to_vec(), scheme.as_bytes().to_vec()),
        (b":authority".to_vec(), host.as_bytes().to_vec()),
        (b":path".to_vec(), b"/grpc.health.v1.Health/Check".to_vec()),
        (b"content-type".to_vec(), b"application/grpc".to_vec()),
        (b"te".to_vec(), b"trailers".to_vec()),
        (b"user-agent".to_vec(), b"uniproxy-check".to_vec()),
    ];
    Ok((fields, body))
}

/// Whether a gRPC reply says SERVING: HTTP 200, `grpc-status: 0`, and a `HealthCheckResponse`
/// whose `status` is 1. Other statuses (NOT_SERVING, SERVICE_UNKNOWN, UNKNOWN) fail the check.
pub(super) fn grpc_verdict(reply: &Reply) -> Result<(), String> {
    if reply.status != Some(200) {
        return Err(format!("gRPC: HTTP status {}", reply.status.map_or("none".to_string(), |s| s.to_string())));
    }
    let status = reply.trailers.iter().chain(reply.headers.iter()).find(|(n, _)| n == "grpc-status").map(|(_, v)| v.as_str());
    match status {
        Some("0") => {}
        Some(other) => return Err(format!("gRPC status {other}")),
        None => return Err("gRPC status missing".into()),
    }
    let body = &reply.body;
    let len = body.get(1..5).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let msg = match (body.first(), len) {
        (Some(0), Some(n)) if body.len() == 5 + n => &body[5..],
        _ => return Err("gRPC: the reply is not one message".into()),
    };
    match health_status(msg) {
        Some(1) => Ok(()),
        Some(2) => Err("gRPC health: NOT_SERVING".into()),
        Some(3) => Err("gRPC health: SERVICE_UNKNOWN".into()),
        _ => Err("gRPC health: no SERVING status".into()),
    }
}

/// The `status` of a `HealthCheckResponse` (field 1, a varint); `None` if it is not there.
fn health_status(msg: &[u8]) -> Option<u64> {
    let mut at = 0;
    while at < msg.len() {
        let tag = varint(msg, &mut at)?;
        match (tag >> 3, tag & 7) {
            (1, 0) => return varint(msg, &mut at),
            (_, 0) => {
                varint(msg, &mut at)?;
            }
            (_, 2) => {
                let n = varint(msg, &mut at)? as usize;
                at = at.checked_add(n).filter(|&a| a <= msg.len())?;
            }
            _ => return None,
        }
    }
    None
}

/// A protobuf varint at `at`, advancing it. `None` if it runs past the end or is too long.
fn varint(buf: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let b = *buf.get(*at)?;
        *at += 1;
        value |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}
