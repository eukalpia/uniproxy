//! The PROXY protocol header a client sends first on an HTTP or HTTPS listener
//! (`proxy_protocol: accept`). It is read one byte at a time, so the request after the header
//! is never consumed: the HTTP code then reads the connection as if the header were absent.

use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, TcpStream};

use crate::proxy_protocol::{self, ProxyHeader, ProxyInfo};

/// Longest header accepted: a v1 line is at most 107 bytes; a v2 header is 16 bytes and a
/// payload of at most 512, which the parser checks as well.
const MAX_HEADER: usize = 528;

/// Reads the client's PROXY header within `limit`. `None` for garbage, an oversized or
/// unfinished header, a closed connection, or the limit passing.
pub async fn read_client_header(client: &TcpStream, limit: Duration) -> Option<ProxyHeader> {
    let fut = async {
        let mut head: Vec<u8> = Vec::with_capacity(108);
        // A one-byte buffer: each recv returns exactly one byte, so nothing past the header is read.
        let mut one = Buf::from_vec(vec![0u8; 1]);
        loop {
            one.clear();
            let (r, b) = client.recv(one).await;
            one = b;
            if !matches!(r, Ok(1)) {
                return None;
            }
            head.push(one.as_slice()[0]);
            match proxy_protocol::parse(&head) {
                Ok(None) if head.len() < MAX_HEADER => continue,
                Ok(Some((info, len))) if len == head.len() => return origin(client, info),
                _ => return None,
            }
        }
    };
    rt::timeout(limit, fut).await.ok().flatten()
}

/// The addresses a header carries; a `LOCAL` header (health checks) means the socket's own.
fn origin(client: &TcpStream, info: ProxyInfo) -> Option<ProxyHeader> {
    match info {
        ProxyInfo::Proxied(h) => Some(h),
        ProxyInfo::Local => Some(ProxyHeader { src: client.peer_addr().ok()?, dst: client.local_addr().ok()? }),
    }
}
