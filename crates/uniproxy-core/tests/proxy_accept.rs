//! Reading the PROXY protocol header a client sends first on an HTTP listener
//! (`proxy_protocol: accept`): exact reads, so the request after the header is not consumed.

use std::io::Write;
use std::net::TcpStream as StdStream;
use std::time::Duration;

use uniproxy_core::proxy_accept::{Ends, read_client_header};
use uniproxy_rt::{self as rt, TcpListener};

fn listener() -> (TcpListener, std::net::SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}

async fn header_of(c: &rt::TcpStream, limit: Duration) -> Option<Ends> {
    let ends = Ends { client: "192.0.2.200:1".parse().unwrap(), local: "192.0.2.201:2".parse().ok() };
    read_client_header(c, ends, limit).await
}

/// Reads exactly `want` bytes from `c`, looping over short reads.
async fn read_n(c: &rt::TcpStream, want: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < want {
        let (r, buf) = c.recv(rt::buf_pool().get()).await;
        let n = r.unwrap();
        assert!(n > 0, "EOF after {} bytes", out.len());
        out.extend_from_slice(&buf.as_slice()[..n]);
    }
    out
}

#[test]
fn reads_a_v1_header_and_leaves_the_request_unread() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut client = StdStream::connect(addr).unwrap();
        client.write_all(b"PROXY TCP4 203.0.113.7 127.0.0.1 40000 80\r\nGET / HTTP/1.1\r\n").unwrap();
        let (c, _) = l.accept().await.unwrap();
        let h = header_of(&c, Duration::from_secs(2)).await.expect("a valid header");
        assert_eq!(h.client, "203.0.113.7:40000".parse().unwrap());
        assert_eq!(h.local, "127.0.0.1:80".parse().ok());
        assert_eq!(read_n(&c, 16).await, b"GET / HTTP/1.1\r\n");
    });
}

#[test]
fn reads_a_v2_header() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut bytes = vec![0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
        bytes.push(0x21); // version 2, PROXY
        bytes.push(0x11); // TCP over IPv4
        bytes.extend_from_slice(&12u16.to_be_bytes());
        bytes.extend_from_slice(&[198, 51, 100, 9]);
        bytes.extend_from_slice(&[10, 0, 0, 1]);
        bytes.extend_from_slice(&5050u16.to_be_bytes());
        bytes.extend_from_slice(&443u16.to_be_bytes());
        bytes.extend_from_slice(b"GET");
        let mut client = StdStream::connect(addr).unwrap();
        client.write_all(&bytes).unwrap();
        let (c, _) = l.accept().await.unwrap();
        let h = header_of(&c, Duration::from_secs(2)).await.expect("a valid v2 header");
        assert_eq!(h.client, "198.51.100.9:5050".parse().unwrap());
        assert_eq!(h.local, "10.0.0.1:443".parse().ok());
        assert_eq!(read_n(&c, 3).await, b"GET");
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
        assert_eq!((h.client.to_string(), h.local), ("192.0.2.200:1".into(), "192.0.2.201:2".parse().ok()));
    });
}

#[test]
fn a_client_without_the_header_is_refused() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut client = StdStream::connect(addr).unwrap();
        client.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        let (c, _) = l.accept().await.unwrap();
        assert!(header_of(&c, Duration::from_secs(2)).await.is_none());
    });
}

#[test]
fn a_silent_client_is_dropped_at_the_limit() {
    rt::block_on(async {
        let (l, addr) = listener();
        let _client = StdStream::connect(addr).unwrap();
        let (c, _) = l.accept().await.unwrap();
        let t = std::time::Instant::now();
        assert!(header_of(&c, Duration::from_millis(100)).await.is_none());
        assert!(t.elapsed() < Duration::from_secs(2));
    });
}

#[test]
fn an_oversized_header_is_refused() {
    rt::block_on(async {
        let (l, addr) = listener();
        let mut client = StdStream::connect(addr).unwrap();
        // A v1 line that never ends stops at the protocol's maximum length.
        client.write_all(&[b'P'; 300]).unwrap();
        let (c, _) = l.accept().await.unwrap();
        assert!(header_of(&c, Duration::from_secs(2)).await.is_none());
    });
}
