//! Reading the PROXY protocol header a client sends first on an HTTP listener
//! (`proxy_protocol: accept`): what has come after it already is handed on.

use std::io::Write;
use std::net::TcpStream as StdStream;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_acl::conn_error::ConnError;
use uniproxy_core::greeting::{Ends, Greeting, read_greeting};
use uniproxy_core::proxy_protocol::kind;
use uniproxy_rt::{self as rt, TcpListener};

fn listener() -> (TcpListener, std::net::SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}

async fn header_of(c: &rt::TcpStream, limit: Duration) -> Result<Greeting, ConnError> {
    let ends = Ends { client: "192.0.2.200:1".parse().unwrap(), local: "192.0.2.201:2".parse().ok() };
    read_greeting(c, None, ends, limit).await
}

/// The `want` bytes after the header: those that came with it, then those of `c`.
async fn read_n(c: &rt::TcpStream, early: Option<Buf>, want: usize) -> Vec<u8> {
    let mut out = early.map(|b| b.as_slice().to_vec()).unwrap_or_default();
    while out.len() < want {
        let (r, buf) = c.recv(rt::buf_pool().get()).await;
        let n = r.unwrap();
        assert!(n > 0, "EOF after {} bytes", out.len());
        out.extend_from_slice(&buf.as_slice()[..n]);
    }
    out
}

#[test]
fn a_v1_header_and_the_request_behind_it() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut client = StdStream::connect(addr).unwrap();
        client.write_all(b"PROXY TCP4 203.0.113.7 127.0.0.1 40000 80\r\nGET / HTTP/1.1\r\n").unwrap();
        let (c, _) = l.accept().await.unwrap();
        let h = header_of(&c, Duration::from_secs(2)).await.expect("a valid header");
        assert_eq!(h.ends.client, "203.0.113.7:40000".parse().unwrap());
        assert_eq!(h.ends.local, "127.0.0.1:80".parse().ok());
        assert_eq!(read_n(&c, h.rest, 16).await, b"GET / HTTP/1.1\r\n");
    });
}

#[test]
fn a_v2_header_with_its_fields() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut bytes = vec![0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
        bytes.push(0x21); // version 2, PROXY
        bytes.push(0x11); // TCP over IPv4
        bytes.extend_from_slice(&21u16.to_be_bytes());
        bytes.extend_from_slice(&[198, 51, 100, 9]);
        bytes.extend_from_slice(&[10, 0, 0, 1]);
        bytes.extend_from_slice(&5050u16.to_be_bytes());
        bytes.extend_from_slice(&443u16.to_be_bytes());
        bytes.extend_from_slice(b"\x02\x00\x06a.test");
        bytes.extend_from_slice(b"GET");
        let mut client = StdStream::connect(addr).unwrap();
        client.write_all(&bytes).unwrap();
        let (c, _) = l.accept().await.unwrap();
        let h = header_of(&c, Duration::from_secs(2)).await.expect("a valid v2 header");
        assert_eq!(h.ends.client, "198.51.100.9:5050".parse().unwrap());
        assert_eq!(h.ends.local, "10.0.0.1:443".parse().ok());
        assert_eq!(h.tlvs.get(kind::AUTHORITY), Some(&b"a.test"[..]));
        assert_eq!(read_n(&c, h.rest, 3).await, b"GET");
    });
}

#[test]
fn an_address_of_ipv4_written_as_ipv6_is_the_one_of_ipv4() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut v2 = b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a\x21\x21\x00\x24".to_vec();
        for ip in ["::ffff:203.0.113.7", "::ffff:127.0.0.1"] {
            v2.extend_from_slice(&ip.parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        v2.extend_from_slice(&[0x9c, 0x40, 0, 80]);
        let v1 = b"PROXY TCP6 ::ffff:203.0.113.7 ::ffff:127.0.0.1 40000 80\r\n".to_vec();
        for header in [v1, v2] {
            let mut client = StdStream::connect(addr).unwrap();
            client.write_all(&header).unwrap();
            let (c, _) = l.accept().await.unwrap();
            let h = header_of(&c, Duration::from_secs(2)).await.expect("a valid header");
            assert_eq!(h.ends.client, "203.0.113.7:40000".parse().unwrap());
            assert_eq!(h.ends.local, "127.0.0.1:80".parse().ok());
        }
    });
}

/// A health check of the proxy in front.
#[test]
fn a_local_header_leaves_the_ends_of_the_socket() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut client = StdStream::connect(addr).unwrap();
        client.write_all(b"PROXY UNKNOWN\r\n").unwrap();
        let (c, _) = l.accept().await.unwrap();
        let h = header_of(&c, Duration::from_secs(2)).await.expect("a valid header");
        assert_eq!((h.ends.client.to_string(), h.ends.local), ("192.0.2.200:1".into(), "192.0.2.201:2".parse().ok()));
    });
}

#[test]
fn a_client_without_the_header_is_refused() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut client = StdStream::connect(addr).unwrap();
        client.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        let (c, _) = l.accept().await.unwrap();
        assert_eq!(header_of(&c, Duration::from_secs(2)).await.err(), Some(ConnError::ProxyNotHeader));
    });
}

#[test]
fn a_client_that_leaves_before_its_header_is_over() {
    rt::block_on(async {
        for (sent, error) in [("", ConnError::ProxyEmpty), ("PROXY TCP4 192.0.2.7", ConnError::ProxyAbort)] {
            let (l, addr) = listener();
            StdStream::connect(addr).unwrap().write_all(sent.as_bytes()).unwrap();
            let (c, _) = l.accept().await.unwrap();
            assert_eq!(header_of(&c, Duration::from_secs(2)).await.err(), Some(error), "{sent}");
        }
    });
}

#[test]
fn a_silent_client_is_dropped_at_the_limit() {
    rt::block_on(async {
        let (l, addr) = listener();
        let _client = StdStream::connect(addr).unwrap();
        let (c, _) = l.accept().await.unwrap();
        let t = std::time::Instant::now();
        assert_eq!(header_of(&c, Duration::from_millis(100)).await.err(), Some(ConnError::ProxyTimeout));
        assert!(t.elapsed() < Duration::from_secs(2));
    });
}

#[test]
fn an_oversized_header_is_refused() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut client = StdStream::connect(addr).unwrap();
        // A v1 line that never ends stops at the protocol's maximum length.
        client.write_all(format!("PROXY TCP4 {}", "1".repeat(300)).as_bytes()).unwrap();
        let (c, _) = l.accept().await.unwrap();
        assert_eq!(header_of(&c, Duration::from_secs(2)).await.err(), Some(ConnError::ProxyBadHeader));
    });
}

/// A listener may have read the beginning of it, however little or much that is.
#[test]
fn a_header_of_which_a_part_was_read_before() {
    const SENT: &[u8] = b"PROXY TCP4 203.0.113.7 127.0.0.1 40000 80\r\nGET / HTTP/1.1\r\n";
    rt::block_on(async {
        for read in [0, 1, 20, 42, 43, 50, SENT.len()] {
            let (l, addr) = listener();
            let mut client = StdStream::connect(addr).unwrap();
            client.write_all(&SENT[read..]).unwrap();
            let (c, _) = l.accept().await.unwrap();
            let ends = Ends { client: "192.0.2.200:1".parse().unwrap(), local: None };
            let early = Some(Buf::from_vec(SENT[..read].to_vec()));
            let h = read_greeting(&c, early, ends, Duration::from_secs(2)).await.expect("a valid header");
            assert_eq!(h.ends.client, "203.0.113.7:40000".parse().unwrap());
            assert_eq!(read_n(&c, h.rest, 16).await, b"GET / HTTP/1.1\r\n", "{read} bytes were there");
        }
        // What is no header is seen at once: nothing more is waited for.
        let (l, addr) = listener();
        let _client = StdStream::connect(addr).unwrap();
        let (c, _) = l.accept().await.unwrap();
        let ends = Ends { client: "192.0.2.200:1".parse().unwrap(), local: None };
        let early = Some(Buf::from_vec(b"GET / HTTP/1.1\r\n".to_vec()));
        assert_eq!(read_greeting(&c, early, ends, Duration::from_secs(9)).await.err(), Some(ConnError::ProxyNotHeader));
    });
}
