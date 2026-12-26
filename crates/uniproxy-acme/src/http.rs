//! A small HTTPS/1.1 client for talking to an ACME CA.
//!
//! One request per connection with `Connection: close`: ACME traffic is a handful of requests
//! per certificate, so keep-alive buys nothing and a fresh TLS session per request keeps the
//! state machine trivial. The response framing comes from `uniproxy-h1`, which rejects the
//! ambiguous forms that enable request smuggling (both `Content-Length` and
//! `Transfer-Encoding`, for example).
//!
//! Limits: for a CA `https` only and DNS host names only (no IP literals, no user info); an address that the
//! operator gives for a helper of his own may be `http` or an IP address ([`parse_own_url`]). Bodies are capped at
//! 1 MiB, and there is one overall deadline per request. Redirects are never followed.

use std::cell::Cell;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::ServerName;
use uniproxy_buf::Buf;
use uniproxy_h1::{
    BodyKind, ChunkedDecoder, H1Error, Header, Limits, Method, Status, parse_response, response_body,
};
use uniproxy_rt::{AsyncStream, TcpStream};
use uniproxy_tls::{ClientConfig, RootsChoice, TlsClientStream, client_config};

use crate::error::Error;

/// Largest response body accepted from a CA. Certificate chains are a few kilobytes.
const MAX_BODY: usize = 1 << 20;

/// A parsed URL, reduced to what the client needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url {
    /// `https`.
    pub(crate) secure: bool,
    /// DNS name (or IP address, without brackets), used for SNI, certificate checks and the `Host` header.
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Path and query, starting with `/`.
    pub(crate) target: String,
}

impl Url {
    /// Another place of the same server: `path` is added to that of this URL, whose query is dropped.
    pub(crate) fn below(&self, path: &str) -> Url {
        let base = self.target.split('?').next().unwrap_or_default().trim_end_matches('/');
        Url { target: format!("{base}{path}"), ..self.clone() }
    }

    /// The same URL with one more parameter. `value` needs no escaping.
    pub(crate) fn with_parameter(&self, name: &str, value: &str) -> Url {
        let sign = if self.target.contains('?') { '&' } else { '?' };
        Url { target: format!("{}{sign}{name}={value}", self.target), ..self.clone() }
    }

    /// Whether what is sent there stays on this machine.
    pub(crate) fn is_local(&self) -> bool {
        self.host == "localhost" || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback())
    }
}

/// A response with lowercase header names and the whole body in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Response {
    pub(crate) status: u16,
    /// Header fields in wire order, names lowercased.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Response {
    /// The first value of a header, looked up case-insensitively.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Parses `https://host[:port][/path]`.
pub(crate) fn parse_url(s: &str) -> Result<Url, Error> {
    let bad = |why: &str| Error::Config(format!("{why}: {s:?}"));
    let rest = s.strip_prefix("https://").ok_or_else(|| bad("not an https URL"))?;
    let url = parse_rest(s, rest, true)?;
    if !url.host.bytes().any(|b| b.is_ascii_alphabetic()) || url.host.contains(':') {
        return Err(bad("host is not a DNS name"));
    }
    Ok(url)
}

/// Parses an address that the operator has written: `http` too, and an IP address too.
pub(crate) fn parse_own_url(s: &str) -> Result<Url, Error> {
    match (s.strip_prefix("https://"), s.strip_prefix("http://")) {
        (Some(rest), _) => parse_rest(s, rest, true),
        (None, Some(rest)) => parse_rest(s, rest, false),
        _ => Err(Error::Config(format!("not an http or https URL: {s:?}"))),
    }
}

/// `rest`: of the URL `s`, what comes after `scheme://`.
fn parse_rest(s: &str, rest: &str, secure: bool) -> Result<Url, Error> {
    let bad = |why: &str| Error::Config(format!("{why}: {s:?}"));
    // It becomes the target of a request as it is, which has nothing but visible ASCII (RFC 9112 3.2).
    if s.bytes().any(|b| !b.is_ascii_graphic() || b == b'#') {
        return Err(bad("control character, space, letter outside of ASCII or fragment in URL"));
    }
    let (authority, target) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(bad("empty host or user info"));
    }
    // (The colons of an IPv6 address are within brackets.)
    let end = if authority.starts_with('[') { authority.find(']').ok_or_else(|| bad("no ] after an IPv6 address"))? + 1 } else { authority.find(':').unwrap_or(authority.len()) };
    let (host, port) = match (&authority[..end], &authority[end..]) {
        (host, "") => (host, if secure { 443 } else { 80 }),
        (host, port) => {
            let port = port.strip_prefix(':').filter(|p| p.bytes().all(|b| b.is_ascii_digit())).and_then(|p| p.parse().ok());
            (host, port.filter(|p| *p != 0).ok_or_else(|| bad("invalid port"))?)
        }
    };
    if let Some(address) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let ip: std::net::Ipv6Addr = address.parse().map_err(|_| bad("not an IPv6 address"))?;
        return Ok(Url { secure, host: ip.to_string(), port, target });
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(Url { secure, host: ip.to_string(), port, target });
    }
    // A DNS name: valid labels of letters, digits and '-', with at least one letter (so that a
    // broken IPv4 address is none) and total length within 253 bytes.
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if host.is_empty()
        || host.len() > 253
        || !host.bytes().any(|b| b.is_ascii_alphabetic())
        || !host.split('.').all(valid_label)
    {
        return Err(bad("host is not a DNS name"));
    }
    Ok(Url { secure, host: host.to_ascii_lowercase(), port, target })
}

/// RFC 9110 `tchar`: the characters a header field name may use.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn h1_error(e: H1Error) -> Error {
    Error::Protocol(format!("HTTP framing: {e:?}"))
}

/// Serializes a request head and body. `method` is `GET`, `HEAD`, `POST` or `DELETE`.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if a header name or value would break the framing (CR, LF, NUL,
/// or a non-token name).
pub(crate) fn build_request(
    method: &str,
    url: &Url,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    if !matches!(method, "GET" | "HEAD" | "POST" | "DELETE") {
        return Err(Error::Protocol(format!("unsupported method {method}")));
    }
    if url.target.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(Error::Protocol("request target contains a control character or space".into()));
    }
    let name = if url.host.contains(':') { format!("[{}]", url.host) } else { url.host.clone() };
    let host = if url.port == if url.secure { 443 } else { 80 } { name } else { format!("{name}:{}", url.port) };
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: uniproxy-acme\r\nConnection: close\r\n",
        url.target
    );
    for (name, value) in headers {
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(Error::Protocol(format!("invalid header name {name:?}")));
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(Error::Protocol(format!("header {name} value contains CR, LF or NUL")));
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if body.is_some() || method == "POST" {
        head.push_str(&format!("Content-Length: {}\r\n", body.map_or(0, <[u8]>::len)));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    Ok(out)
}

/// Tries to parse one complete response from `acc`, the bytes received so far.
///
/// Returns `Ok(None)` when more input is needed. `eof` says the peer has closed: a body
/// delimited by close is complete then, but only if `clean`: the TLS connection ended with its
/// close_notify. Without it the peer may have cut the body short. `method` is the request method,
/// which decides whether the response can have a body at all (`HEAD` cannot).
pub(crate) fn parse_message(mut acc: &[u8], method: &str, eof: bool, clean: bool) -> Result<Option<Response>, Error> {
    let limits = Limits::default();
    let mut fields;
    let (head, head_len) = loop {
        fields = vec![Header::default(); limits.max_headers];
        match parse_response(acc, &limits, &mut fields).map_err(h1_error)? {
            Status::Partial => return Ok(None),
            // Interim responses come before the answer (RFC 9110 15.2). The one that ends HTTP is an answer.
            Status::Complete { value, head_len } if matches!(value.status, 100 | 102..=199) => acc = &acc[head_len..],
            Status::Complete { value, head_len } => break (value, head_len),
        }
    };
    let status = head.status;
    let headers: Vec<(String, String)> = head
        .headers
        .iter()
        .map(|h| {
            (
                String::from_utf8_lossy(h.name).to_ascii_lowercase(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();
    // uniproxy-h1 lets Transfer-Encoding win over Content-Length in a response. We refuse the
    // pair: it is the CL.TE desync shape, and a CA has no reason to send it.
    let has = |name: &str| headers.iter().any(|(n, _)| n == name);
    if has("content-length") && has("transfer-encoding") {
        return Err(Error::Protocol("response has both Content-Length and Transfer-Encoding".into()));
    }
    let req_method = if method == "HEAD" { Method::Head } else { Method::Get };
    let kind = response_body(&head, &req_method).map_err(h1_error)?;
    let rest = &acc[head_len..];
    let body = match kind {
        BodyKind::None => Vec::new(),
        BodyKind::Length(n) => {
            let n = usize::try_from(n).ok().filter(|n| *n <= MAX_BODY).ok_or_else(body_too_large)?;
            if rest.len() < n {
                return Ok(None);
            }
            rest[..n].to_vec()
        }
        BodyKind::Chunked => match decode_chunked(rest)? {
            Some(body) => body,
            None => return Ok(None),
        },
        BodyKind::UntilClose => {
            if !eof {
                return Ok(None);
            }
            if !clean {
                return Err(Error::Protocol("the body was closed without TLS close_notify, it may be cut short".into()));
            }
            if rest.len() > MAX_BODY {
                return Err(body_too_large());
            }
            rest.to_vec()
        }
    };
    Ok(Some(Response { status, headers, body }))
}

fn body_too_large() -> Error {
    Error::Protocol(format!("response body larger than {MAX_BODY} bytes"))
}

/// Decodes a complete chunked body from `input`, or `None` if it is not complete yet.
fn decode_chunked(input: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let mut decoder = ChunkedDecoder::new(Limits::default());
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let d = decoder.decode(&input[pos..]).map_err(h1_error)?;
        if let Some(range) = d.data {
            out.extend_from_slice(&input[pos + range.start..pos + range.end]);
            if out.len() > MAX_BODY {
                return Err(body_too_large());
            }
        }
        pos += d.consumed;
        if d.done {
            return Ok(Some(out));
        }
        if d.consumed == 0 {
            return Ok(None);
        }
    }
}

/// The HTTPS client: the TLS configuration, the timeout, and where the CA is.
pub(crate) struct HttpClient {
    tls: Arc<ClientConfig>,
    timeout: Duration,
    /// The host that the operator has named, that of the directory. All other URLs come from there.
    ca: Option<String>,
    /// Where that host was when it first showed its certificate. It is asked for before all others.
    ca_is_at: Cell<Option<Place>>,
}

/// Where an address leads to: the later, the further inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Internet,
    /// A network of the operator.
    Network,
    ThisMachine,
    /// What only the neighbours on the link know: clouds tell a machine about itself there.
    Link,
    /// It is not of a single host.
    Nowhere,
}

impl HttpClient {
    pub(crate) fn new(roots: RootsChoice, timeout: Duration) -> Result<HttpClient, Error> {
        let tls = client_config(roots, &[]).map_err(|e| Error::Tls(e.to_string()))?;
        Ok(HttpClient { tls, timeout, ca: None, ca_is_at: Cell::new(None) })
    }

    /// For the CA whose directory is at `url`.
    pub(crate) fn of_ca(self, url: &Url) -> HttpClient {
        HttpClient { ca: Some(url.host.clone()), ..self }
    }

    #[cfg(test)]
    pub(crate) fn knows_the_ca(&self) -> bool {
        self.ca_is_at.get().is_some()
    }

    /// Those of `addrs`, the addresses of `host`, that a request may go to. The answers of a CA name other hosts than
    /// the operator has, and the look-up of a name may say something else from one request to the next. Wherever
    /// that leads, it is no further inside than the CA itself was when it showed its certificate: one of the Internet
    /// reaches nothing in the networks of the operator, and one in such a network has its neighbours there, but
    /// nothing on this machine. (To which of the hosts and ports there is up to the CA: RFC 8555, 7.1.)
    fn allowed(&self, host: &str, mut addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, Error> {
        let Some(ca) = &self.ca else { return Ok(addrs) };
        let most = match self.ca_is_at.get() {
            // The operator has said that it is there.
            None if host == ca => return Ok(addrs),
            at => at.unwrap_or(Place::Internet),
        };
        let first = addrs.first().copied();
        addrs.retain(|a| place(a.ip()) <= most);
        match first {
            Some(a) if addrs.is_empty() => Err(Error::Protocol(format!("the CA names {host}, which leads to {}: that is further inside than where the CA itself is", a.ip()))),
            _ => Ok(addrs),
        }
    }

    /// Performs one request. The whole exchange (connect, handshake, send, receive) must finish
    /// within the timeout.
    pub(crate) async fn request(
        &self,
        method: &str,
        url: &Url,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Response, Error> {
        let request = build_request(method, url, headers, body)?;
        uniproxy_rt::timeout(self.timeout, self.exchange(method, url, request))
            .await
            .map_err(|_| Error::Timeout)?
    }

    async fn exchange(&self, method: &str, url: &Url, request: Vec<u8>) -> Result<Response, Error> {
        let (tcp, ip) = connect(&url.host, self.allowed(&url.host, look_up(&url.host, url.port).await?)?).await?;
        if !url.secure {
            tcp.send_all(Buf::from_vec(request)).await.0?;
            return read_response(&tcp, method).await;
        }
        let server = ServerName::try_from(url.host.clone())
            .map_err(|e| Error::Config(format!("host name {:?}: {e}", url.host)))?;
        let tls = TlsClientStream::connect(tcp, server, self.tls.clone()).await?;
        // (Its certificate is good: this is the CA, whoever else may answer at its other addresses.)
        if self.ca_is_at.get().is_none() && self.ca.as_ref() == Some(&url.host) {
            self.ca_is_at.set(Some(place(ip)));
        }
        let (sent, _) = tls.send_all(Buf::from_vec(request)).await;
        sent?;
        read_response(&tls, method).await
    }
}

fn place(ip: IpAddr) -> Place {
    let (is_nowhere, is_link, is_here, is_network) = match ip.to_canonical() {
        IpAddr::V4(a) => {
            let [first, second, ..] = a.octets();
            // (100.64.0.0/10 is the inside of a provider: RFC 6598.)
            let is_network = a.is_private() || (first == 100 && second & 0xc0 == 64);
            (a.is_unspecified() || a.is_multicast() || a.is_broadcast(), a.is_link_local(), a.is_loopback(), is_network)
        }
        IpAddr::V6(a) => (a.is_unspecified() || a.is_multicast(), a.is_unicast_link_local(), a.is_loopback(), a.is_unique_local()),
    };
    match () {
        () if is_nowhere => Place::Nowhere,
        () if is_link => Place::Link,
        () if is_here => Place::ThisMachine,
        () if is_network => Place::Network,
        () => Place::Internet,
    }
}

/// The addresses of `host`, from the system resolver (`getaddrinfo`), which waits for its answer: on
/// another thread, for this one has clients.
async fn look_up(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let name = host.to_owned();
    let looked = uniproxy_rt::aside(move || (name.as_str(), port).to_socket_addrs().map(Iterator::collect)).await;
    looked.unwrap_or_else(|| Err(io::Error::other("no thread to look up the name")))
}

/// Connects to the first of `addrs`, those of `host`, that accepts the connection, and says which it is.
async fn connect(host: &str, addrs: Vec<SocketAddr>) -> Result<(TcpStream, IpAddr), Error> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("no address for {host}"));
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok((stream, addr.ip())),
            Err(e) => last = e,
        }
    }
    Err(last.into())
}

/// Reads until [`parse_message`] yields a response or the peer closes the connection.
async fn read_response(stream: &impl AsyncStream, method: &str) -> Result<Response, Error> {
    const READ_CHUNK: usize = 16 * 1024;
    // Head plus body: anything beyond this is not a response we will accept.
    const MAX_RAW: usize = MAX_BODY + 64 * 1024;
    let mut acc: Vec<u8> = Vec::new();
    let mut eof = false;
    let mut clean = false;
    loop {
        if let Some(response) = parse_message(&acc, method, eof, clean)? {
            return Ok(response);
        }
        if eof {
            return Err(Error::Protocol("connection closed before the response was complete".into()));
        }
        let mut buf = Buf::from_vec(vec![0u8; READ_CHUNK]);
        buf.clear();
        let (received, buf) = stream.recv(buf).await;
        match received {
            Ok(0) => {
                eof = true;
                clean = true;
            }
            Ok(_) => {
                acc.extend_from_slice(buf.as_slice());
                if acc.len() > MAX_RAW {
                    return Err(body_too_large());
                }
            }
            // A peer that drops TCP without close_notify. Framing decides whether that is
            // an error: a body delimited by close is complete, anything else is not.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => eof = true,
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        parse_url(s).unwrap()
    }

    #[test]
    fn parse_url_defaults_port_and_path() {
        assert_eq!(
            url("https://acme-v02.api.letsencrypt.org/directory"),
            Url { secure: true, host: "acme-v02.api.letsencrypt.org".into(), port: 443, target: "/directory".into() }
        );
        assert_eq!(url("https://example.com").target, "/");
    }

    #[test]
    fn parse_url_takes_port_and_query() {
        assert_eq!(
            url("https://localhost:14000/dir?x=1"),
            Url { secure: true, host: "localhost".into(), port: 14000, target: "/dir?x=1".into() }
        );
    }

    #[test]
    fn parse_url_rejects_what_the_client_cannot_do() {
        for bad in [
            "http://example.com/",
            "example.com/",
            "https://",
            "https://user@example.com/",
            "https://[::1]:443/",
            "https://192.0.2.1/",
            "https://example.com:0/",
            "https://example.com:x/",
            "https://exa mple.com/",
            "https://example.com/a b",
            "https://example.com/caf\u{e9}",
            "https://example.com/a\r\nX: y",
            "https://example.com/#frag",
            "https://a..b/",
            "https://-bad.example.com/",
            "https://bad-.example.com/",
            "https://.example.com/",
            "https://example.com./",
        ] {
            assert!(parse_url(bad).is_err(), "accepted {bad:?}");
        }
        let long_label = format!("https://{}.com/", "a".repeat(64));
        assert!(parse_url(&long_label).is_err(), "accepted >63-byte DNS label");
    }

    #[test]
    fn an_address_of_the_operator_may_be_plain_or_an_ip_address() {
        let own = |s: &str| parse_own_url(s).unwrap();
        let is = |s: &str, secure, host: &str, port, target: &str| assert_eq!(own(s), Url { secure, host: host.into(), port, target: target.into() }, "{s}");
        is("http://ask:5555/check", false, "ask", 5555, "/check");
        is("http://127.0.0.1", false, "127.0.0.1", 80, "/");
        is("https://[2001:DB8::1]/a?b=c", true, "2001:db8::1", 443, "/a?b=c");
        is("http://[::1]:81", false, "::1", 81, "/");
        for bad in ["ftp://a/", "a/b", "http://", "http://a@b/", "http://[::1", "http://[::1]x/", "http://[::g]/", "http://1.2.3/", "http://a:+80/", "http://a:/", "http://::1/", "http://a/#b", "http://a/ b"] {
            assert!(parse_own_url(bad).is_err(), "accepted {bad:?}");
        }
        assert!(own("http://localhost:1/").is_local() && own("http://127.8.0.1/").is_local() && own("https://[::1]/").is_local());
        assert!(!own("http://10.0.0.1/").is_local() && !own("http://localhost.example.com/").is_local());
        let head = |s: &str| String::from_utf8(build_request("DELETE", &own(s), &[], None).unwrap()).unwrap();
        assert!(head("http://[::1]:81/x").starts_with("DELETE /x HTTP/1.1\r\nHost: [::1]:81\r\n"));
        assert!(head("http://a.test/x").contains("\r\nHost: a.test\r\n") && head("https://a.test:80/").contains("Host: a.test:80\r\n"));
    }

    #[test]
    fn a_place_below_an_address_and_a_parameter_more() {
        let own = |s: &str| parse_own_url(s).unwrap();
        for (base, want) in [("https://a.test", "/update"), ("https://a.test/", "/update"), ("https://a.test/v1/?x=1", "/v1/update")] {
            assert_eq!(own(base).below("/update").target, want);
        }
        assert_eq!(own("http://a/check").with_parameter("domain", "b.test").target, "/check?domain=b.test");
        assert_eq!(own("http://a/check?k=v").with_parameter("domain", "b.test").target, "/check?k=v&domain=b.test");
    }

    #[test]
    fn build_request_frames_head_and_body() {
        let u = url("https://localhost:14000/acme/new-order");
        let req = build_request(
            "POST",
            &u,
            &[("Content-Type", "application/jose+json")],
            Some(b"{}"),
        )
        .unwrap();
        let text = String::from_utf8(req).unwrap();
        assert!(text.starts_with("POST /acme/new-order HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("\r\nHost: localhost:14000\r\n"), "{text}");
        assert!(text.contains("\r\nConnection: close\r\n"), "{text}");
        assert!(text.contains("\r\nContent-Type: application/jose+json\r\n"), "{text}");
        assert!(text.contains("\r\nContent-Length: 2\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\n{}"), "{text}");
    }

    #[test]
    fn build_request_omits_default_port_and_length_for_get() {
        let req = build_request("GET", &url("https://example.com/d"), &[], None).unwrap();
        let text = String::from_utf8(req).unwrap();
        assert!(text.contains("\r\nHost: example.com\r\n"), "{text}");
        assert!(!text.contains("Content-Length"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    #[test]
    fn build_request_refuses_header_injection() {
        let u = url("https://example.com/");
        assert!(build_request("GET", &u, &[("X-A", "1\r\nX-Evil: 1")], None).is_err());
        assert!(build_request("GET", &u, &[("X A", "1")], None).is_err());
        assert!(build_request("GET", &u, &[("", "1")], None).is_err());
    }

    fn addrs(ips: &[&str]) -> Vec<SocketAddr> {
        ips.iter().map(|ip| SocketAddr::new(ip.parse().unwrap(), 443)).collect()
    }

    /// The client of a CA that was asked for at `ip`.
    fn client_of_ca_at(ip: &str) -> HttpClient {
        let client = HttpClient::new(RootsChoice::WebPki, Duration::from_secs(1)).unwrap().of_ca(&url("https://ca.test/dir"));
        assert_eq!(client.allowed("ca.test", addrs(&[ip])).unwrap(), addrs(&[ip]), "wherever the operator has it");
        client.ca_is_at.set(Some(place(ip.parse().unwrap())));
        client
    }

    const INTERNET: [&str; 5] = ["203.0.113.2", "2001:db8::1", "100.128.0.1", "172.32.0.1", "::ffff:203.0.113.2"];
    const NETWORK: [&str; 6] = ["10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fd00::1", "::ffff:10.0.0.1"];
    const HERE: [&str; 3] = ["127.0.0.1", "127.0.1.1", "::1"];
    const LINK: [&str; 3] = ["169.254.169.254", "fe80::1", "::ffff:169.254.169.254"];
    const NOWHERE: [&str; 4] = ["0.0.0.0", "::", "224.0.0.1", "255.255.255.255"];

    /// Wherever the names in its answers lead, and that of the CA itself at the next look: one of the Internet, one in
    /// a network of the operator with neighbours there, and one on this machine that is known by an address of it.
    #[test]
    fn a_ca_leads_no_further_inside_than_it_is_itself() {
        for (at, yes, no) in [
            ("203.0.113.1", &[&INTERNET[..]][..], &[&NETWORK[..], &HERE, &LINK, &NOWHERE][..]),
            ("10.0.0.5", &[&INTERNET, &NETWORK], &[&HERE, &LINK, &NOWHERE]),
            ("127.0.0.1", &[&INTERNET, &NETWORK, &HERE], &[&LINK, &NOWHERE]),
        ] {
            let client = client_of_ca_at(at);
            for host in ["other.test", "ca.test"] {
                for ip in yes.iter().copied().flatten() {
                    assert_eq!(client.allowed(host, addrs(&[ip])).unwrap(), addrs(&[ip]), "{at}: {host} at {ip}");
                }
                for ip in no.iter().copied().flatten() {
                    assert!(client.allowed(host, addrs(&[ip])).is_err(), "{at}: {host} at {ip}");
                    assert_eq!(client.allowed(host, addrs(&[ip, "203.0.113.2"])).unwrap(), addrs(&["203.0.113.2"]), "{at}: {host} at {ip}");
                }
                // A name without an address is another error.
                assert_eq!(client.allowed(host, Vec::new()).unwrap(), []);
            }
        }
        // Nobody has asked the CA yet, or its certificate was not good.
        let early = HttpClient::new(RootsChoice::WebPki, Duration::from_secs(1)).unwrap().of_ca(&url("https://ca.test/dir"));
        assert!(early.allowed("other.test", addrs(&["10.0.0.1"])).is_err());
        // What the operator names himself is where he says.
        let own = HttpClient::new(RootsChoice::WebPki, Duration::from_secs(1)).unwrap();
        for ip in NETWORK.iter().chain(&HERE) {
            assert_eq!(own.allowed("helper.test", addrs(&[ip])).unwrap(), addrs(&[ip]));
        }
    }

    fn parse(raw: &str, method: &str, eof: bool) -> Result<Option<Response>, Error> {
        parse_message(raw.as_bytes(), method, eof, eof)
    }

    #[test]
    fn a_body_delimited_by_close_needs_close_notify() {
        let raw = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nthe whole body";
        assert_eq!(parse_message(raw.as_bytes(), "GET", true, true).unwrap().unwrap().body, b"the whole body");
        assert!(parse_message(raw.as_bytes(), "GET", true, false).is_err(), "a cut body is no body");
    }

    #[test]
    fn content_length_body_waits_for_all_bytes() {
        assert_eq!(parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", "GET", false).unwrap(), None);
        let r = parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "GET", false).unwrap().unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");
    }

    #[test]
    fn partial_head_needs_more_input() {
        assert_eq!(parse("HTTP/1.1 200 OK\r\nContent-Le", "GET", false).unwrap(), None);
    }

    #[test]
    fn chunked_body_is_decoded_and_waits_for_the_last_chunk() {
        let full = "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let r = parse(full, "POST", false).unwrap().unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.body, b"hello world");
        for cut in 1..full.len() {
            let partial = &full[..cut];
            if partial.ends_with("0\r\n\r\n") {
                continue;
            }
            assert_eq!(parse(partial, "POST", false).unwrap(), None, "cut at {cut}");
        }
    }

    /// RFC 9110 section 15.2: interim responses may come before the answer, asked for or not.
    #[test]
    fn interim_responses_are_passed_over() {
        let hints = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
        assert_eq!(parse(hints, "GET", false).unwrap(), None);
        let r = parse(&format!("{hints}HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), "GET", false).unwrap().unwrap();
        assert_eq!((r.status, &r.body[..]), (200, &b"ok"[..]));
        assert_eq!(parse("HTTP/1.1 101 Switching Protocols\r\n\r\n", "GET", false).unwrap().unwrap().status, 101);
    }

    #[test]
    fn body_delimited_by_close_completes_only_at_eof() {
        let raw = "HTTP/1.1 200 OK\r\n\r\nabc";
        assert_eq!(parse(raw, "GET", false).unwrap(), None);
        assert_eq!(parse(raw, "GET", true).unwrap().unwrap().body, b"abc");
    }

    #[test]
    fn head_response_has_no_body_even_with_a_length() {
        let r = parse("HTTP/1.1 200 OK\r\nReplay-Nonce: abc\r\nContent-Length: 10\r\n\r\n", "HEAD", false)
            .unwrap()
            .unwrap();
        assert!(r.body.is_empty());
        assert_eq!(r.header("replay-nonce"), Some("abc"));
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let r = parse("HTTP/1.1 200 OK\r\nRetry-After: 7\r\nContent-Length: 0\r\n\r\n", "GET", false).unwrap().unwrap();
        assert_eq!(r.header("retry-after"), Some("7"));
        assert_eq!(r.header("RETRY-AFTER"), Some("7"));
        assert_eq!(r.header("missing"), None);
    }

    #[test]
    fn conflicting_framing_is_refused() {
        // Content-Length with Transfer-Encoding is the CL.TE smuggling shape.
        let raw = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(parse(raw, "GET", true).is_err());
    }

    #[test]
    fn garbage_status_line_is_a_protocol_error() {
        assert!(matches!(parse("FTP/9 nope\r\n\r\n", "GET", false), Err(Error::Protocol(_))));
    }
}
