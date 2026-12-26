//! The HTTP exchange of an OCSP request: a POST to the responder that the certificate names, one
//! deadline for all of it, no redirects, an answer of at most 64 KiB, `Connection: close`. It is HTTP/1.0,
//! to which nobody answers in chunks. Plain
//! `http://` only for now: an `https://` responder is refused, not dialled. No I/O in the parsing
//! functions, so that the limits are tested without a socket.

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_rt::TcpStream;

/// Largest OCSP response taken from a responder.
pub(crate) const MAX_ANSWER: usize = 64 * 1024;
/// Largest status line and headers.
const MAX_HEAD: usize = 16 * 1024;

/// Why an exchange failed. Every one of them is a failed update, with the same status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The URL names something this client does not do (`https://`, a user name, a bad port).
    Unsupported(String),
    /// Connecting, resolving or sending failed.
    Transport(String),
    /// The whole exchange took longer than the timeout.
    Timeout,
    /// The answer, or its head, is larger than the limits.
    TooLarge,
    /// The answer does not follow HTTP/1.x, or it is cut short.
    Protocol(String),
    /// A status other than 200: redirects included, which are not followed.
    Status(u16),
}

pub(crate) fn text_of(e: &Failure) -> String {
    match e {
        Failure::Unsupported(why) => why.clone(),
        Failure::Transport(why) => format!("connection failed: {why}"),
        Failure::Timeout => "timeout".to_string(),
        Failure::TooLarge => "the answer is too large".to_string(),
        Failure::Protocol(why) => why.clone(),
        Failure::Status(code) => format!("HTTP status {code}"),
    }
}

/// An `http://` URL, reduced to what the request needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
}

impl Url {
    /// The `Host` header value: the port only when it is not 80.
    fn host_header(&self) -> String {
        if self.port == 80 { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }
}

/// Reads `http://host[:port][/path]`. A host with `@`, `[`, or a space is refused.
pub(crate) fn parse_http_url(text: &str) -> Result<Url, Failure> {
    let unsupported = |why: &str| Failure::Unsupported(format!("{why}: {text}"));
    let rest = match text.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("http://") => &text[7..],
        _ if text.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")) => {
            return Err(unsupported("an https responder is not supported yet"));
        }
        _ => return Err(unsupported("not an http URL")),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains(['@', '[', ']', '?', '#', ' ', '\t']) || path.contains('#') {
        return Err(unsupported("bad host"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port.parse::<u16>().map_err(|_| unsupported("bad port"))?;
            if port == 0 {
                return Err(unsupported("bad port"));
            }
            (host, port)
        }
        None => (authority, 80),
    };
    // It goes into the request as it is: nothing in it may end a line, or the target.
    if host.is_empty() || !rest.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(unsupported("bad host or path"));
    }
    Ok(Url { host: host.to_string(), port, path: path.to_string() })
}

/// Reads an answer as far as `raw` goes. `Ok(None)`: more bytes are needed. `eof` says the peer has
/// closed the connection, so an answer delimited by the close is complete at its end.
pub(crate) fn parse_answer(raw: &[u8], eof: bool) -> Result<Option<Vec<u8>>, Failure> {
    let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) else {
        if raw.len() > MAX_HEAD {
            return Err(Failure::TooLarge);
        }
        return if eof { Err(Failure::Protocol("the connection closed before the head".into())) } else { Ok(None) };
    };
    if head_end > MAX_HEAD {
        return Err(Failure::TooLarge);
    }
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| Failure::Protocol("the head is not text".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(Failure::Protocol(format!("not HTTP/1: {status_line}")));
    }
    let code = parts.next().unwrap_or_default();
    let status: u16 = match code.as_bytes() {
        [a, b, c] if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() => code.parse().unwrap_or(0),
        _ => return Err(Failure::Protocol(format!("bad status line: {status_line}"))),
    };
    let mut length: Option<usize> = None;
    for line in lines.filter(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return Err(Failure::Protocol("a header without a colon".into()));
        };
        let name = name.trim_end().to_ascii_lowercase();
        if name == "transfer-encoding" {
            return Err(Failure::Protocol("a chunked answer is not read".into()));
        }
        if name == "content-length" {
            let n: usize = value.trim().parse().map_err(|_| Failure::Protocol("bad Content-Length".into()))?;
            if length.is_some_and(|old| old != n) {
                return Err(Failure::Protocol("two Content-Length headers".into()));
            }
            if n > MAX_ANSWER {
                return Err(Failure::TooLarge);
            }
            length = Some(n);
        }
    }
    if status != 200 {
        return Err(Failure::Status(status));
    }
    let body = &raw[head_end..];
    match length {
        Some(n) if body.len() >= n => Ok(Some(body[..n].to_vec())),
        Some(_) if eof => Err(Failure::Protocol("the answer is shorter than its Content-Length".into())),
        Some(_) => Ok(None),
        None if body.len() > MAX_ANSWER => Err(Failure::TooLarge),
        None if eof => Ok(Some(body.to_vec())),
        None => Ok(None),
    }
}

/// POSTs `body` to `url` (through `proxy`, when there is one, with the absolute URL as the target),
/// and returns the answer. The whole exchange must finish within `timeout`.
pub(crate) async fn post(url: &Url, proxy: Option<&Url>, body: &[u8], timeout: Duration) -> Result<Vec<u8>, Failure> {
    let via = proxy.unwrap_or(url);
    let target = if proxy.is_some() { format!("http://{}{}", url.host_header(), url.path) } else { url.path.clone() };
    let mut request = format!(
        "POST {target} HTTP/1.0\r\nHost: {}\r\nContent-Type: application/ocsp-request\r\nAccept: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        url.host_header(),
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    let exchange = async {
        let stream = connect(via, |ip| proxy.is_some() || may_answer(ip)).await?;
        let (sent, _) = stream.send_all(Buf::from_vec(request)).await;
        sent.map_err(|e| Failure::Transport(e.to_string()))?;
        read_answer(&stream).await
    };
    uniproxy_rt::timeout(timeout, exchange).await.map_err(|_| Failure::Timeout)?
}

/// Whether a responder may have this address. The certificate names it, and not the operator. That of a private CA may
/// be in any network of theirs, or on this machine; but there is none behind an address that only the neighbours on the
/// link know (clouds tell a machine about itself there), nor behind one that is not of a single host.
fn may_answer(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => !(a.is_link_local() || a.is_unspecified() || a.is_multicast() || a.is_broadcast()),
        IpAddr::V6(a) => !(a.is_unicast_link_local() || a.is_unspecified() || a.is_multicast()),
    }
}

/// Resolves the name without waiting on the loop (the resolver blocks), and connects to the first
/// address that `may` be used and accepts.
async fn connect(via: &Url, may: impl Fn(IpAddr) -> bool) -> Result<TcpStream, Failure> {
    let (host, port) = (via.host.clone(), via.port);
    let looked = uniproxy_rt::aside(move || (host.as_str(), port).to_socket_addrs().map(|all| all.collect::<Vec<SocketAddr>>())).await;
    let addrs = looked
        .ok_or_else(|| Failure::Transport("no thread to look the name up".into()))?
        .map_err(|e| Failure::Transport(e.to_string()))?;
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("no address for {}", via.host));
    for addr in addrs {
        if !may(addr.ip()) {
            last = io::Error::new(io::ErrorKind::AddrNotAvailable, format!("no responder has the address {}", addr.ip()));
            continue;
        }
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(Failure::Transport(last.to_string()))
}

async fn read_answer(stream: &TcpStream) -> Result<Vec<u8>, Failure> {
    const CHUNK: usize = 16 * 1024;
    let mut acc: Vec<u8> = Vec::new();
    let mut eof = false;
    loop {
        if let Some(body) = parse_answer(&acc, eof)? {
            return Ok(body);
        }
        if eof {
            return Err(Failure::Protocol("the connection closed before the answer".into()));
        }
        // Received bytes go to the spare space of the buffer: it starts empty.
        let mut buf = Buf::from_vec(vec![0u8; CHUNK]);
        buf.clear();
        let (received, buf) = stream.recv(buf).await;
        match received {
            Ok(0) => eof = true,
            Ok(_) => {
                acc.extend_from_slice(buf.as_slice());
                if acc.len() > MAX_HEAD + MAX_ANSWER {
                    return Err(Failure::TooLarge);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => eof = true,
            Err(e) => return Err(Failure::Transport(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_http_url_is_read_with_its_port_and_path_and_others_are_refused() {
        assert_eq!(parse_http_url("http://ocsp.test/x"), Ok(Url { host: "ocsp.test".into(), port: 80, path: "/x".into() }));
        assert_eq!(parse_http_url("HTTP://ocsp.test:8080"), Ok(Url { host: "ocsp.test".into(), port: 8080, path: "/".into() }));
        assert!(matches!(parse_http_url("https://ocsp.test/"), Err(Failure::Unsupported(_))));
        for bad in [
            "ftp://x",
            "http://",
            "http://user@h/",
            "http://[::1]/",
            "http://h:0/",
            "http://h:99999/",
            "http://h:x/",
            "http:///p",
            "http://h/a b",
            "http://h/a\r\nX: y",
            "http://h/\u{e9}",
            "http://h/x#frag",
            "http://h?x/y",
        ] {
            assert!(matches!(parse_http_url(bad), Err(Failure::Unsupported(_))), "{bad}");
        }
    }

    #[test]
    fn a_responder_has_the_address_of_a_host() {
        for ip in ["203.0.113.1", "10.0.0.1", "192.168.0.1", "127.0.0.1", "::1", "fd00::1", "2001:db8::1"] {
            assert!(may_answer(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["169.254.169.254", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "fe80::1", "ff02::1", "::ffff:169.254.169.254"] {
            assert!(!may_answer(ip.parse().unwrap()), "{ip}");
        }
        let url = parse_http_url("http://169.254.169.254/ocsp").unwrap();
        let asked = uniproxy_rt::block_on(post(&url, None, b"", Duration::from_secs(5)));
        assert!(matches!(&asked, Err(Failure::Transport(why)) if why.contains("no responder")), "{asked:?}");
    }

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";

    #[test]
    fn an_answer_with_a_length_is_complete_only_when_all_its_bytes_are_there() {
        for cut in 0..OK.len() {
            assert_eq!(parse_answer(&OK[..cut], false), Ok(None), "cut at {cut}");
        }
        assert_eq!(parse_answer(OK, false), Ok(Some(b"abc".to_vec())));
        assert!(matches!(parse_answer(&OK[..OK.len() - 1], true), Err(Failure::Protocol(_))), "a close before the end");
    }

    #[test]
    fn an_answer_without_a_length_ends_with_the_close() {
        let raw = b"HTTP/1.0 200 OK\r\n\r\nxyz";
        assert_eq!(parse_answer(raw, false), Ok(None));
        assert_eq!(parse_answer(raw, true), Ok(Some(b"xyz".to_vec())));
    }

    #[test]
    fn redirects_errors_and_chunked_answers_are_refused() {
        assert_eq!(parse_answer(b"HTTP/1.1 302 Found\r\nLocation: http://x/\r\nContent-Length: 0\r\n\r\n", false), Err(Failure::Status(302)));
        assert_eq!(parse_answer(b"HTTP/1.1 503 No\r\nContent-Length: 0\r\n\r\n", false), Err(Failure::Status(503)));
        assert!(matches!(parse_answer(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", false), Err(Failure::Protocol(_))));
        assert!(matches!(parse_answer(b"SMTP/1.1 200 OK\r\n\r\n", false), Err(Failure::Protocol(_))));
        assert!(matches!(parse_answer(b"HTTP/1.1 2x0 OK\r\n\r\n", false), Err(Failure::Protocol(_))));
    }

    #[test]
    fn an_answer_over_64_kib_is_too_large_whether_its_length_says_so_or_not() {
        let big = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_ANSWER + 1);
        assert_eq!(parse_answer(big.as_bytes(), false), Err(Failure::TooLarge));
        let mut open = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        open.extend(vec![b'a'; MAX_ANSWER + 1]);
        assert_eq!(parse_answer(&open, false), Err(Failure::TooLarge));
        let mut at_limit = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        at_limit.extend(vec![b'a'; MAX_ANSWER]);
        assert_eq!(parse_answer(&at_limit, true).map(|b| b.map(|b| b.len())), Ok(Some(MAX_ANSWER)));
        let endless_head = vec![b'h'; MAX_HEAD + 1];
        assert_eq!(parse_answer(&endless_head, false), Err(Failure::TooLarge));
        let mut oversized_complete_head = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        oversized_complete_head.extend(vec![b'a'; MAX_HEAD]);
        oversized_complete_head.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(parse_answer(&oversized_complete_head, false), Err(Failure::TooLarge));
    }
}
