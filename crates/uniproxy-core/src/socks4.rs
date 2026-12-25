//! A server behind a SOCKS4 proxy (`server_socket.socks4`): the proxy opens the connection for us,
//! and what goes over ours to it afterwards is what goes over that one.

use std::io;
use std::net::{IpAddr, SocketAddr};

use uniproxy_buf::Buf;
use uniproxy_rt::{ConnectOpts, TcpStream};

/// Who we are, for a proxy that wants to know.
const USER: &[u8] = b"uniproxy\0";

/// The answer: a zero, the code, and six bytes that say nothing here.
const ANSWER: usize = 8;
const GRANTED: u8 = 90;

/// Opens a connection to `server` through `proxy`, to which `opts` apply.
pub(crate) async fn connect(proxy: SocketAddr, server: SocketAddr, opts: &ConnectOpts) -> io::Result<TcpStream> {
    let IpAddr::V4(ip) = server.ip().to_canonical() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "SOCKS4 has no IPv6 addresses"));
    };
    if ip.octets()[..3] == [0; 3] {
        // For SOCKS4a that means: a name comes after the user.
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("a SOCKS4 proxy does not take {ip} for an address")));
    }
    // Otherwise it would look as if the server itself had said this.
    let of_proxy = |e: io::Error| io::Error::new(e.kind(), format!("SOCKS4 proxy {proxy}: {e}"));
    let tcp = TcpStream::connect_with(proxy, opts).await.map_err(of_proxy)?;
    let request = [&[4, 1][..], &server.port().to_be_bytes(), &ip.octets(), USER].concat();
    tcp.send_all(Buf::from_vec(request)).await.0.map_err(of_proxy)?;
    // There is no room for more than the answer: the server may have begun to speak.
    let mut answer = Buf::from_vec(vec![0; ANSWER]);
    answer.clear();
    while answer.len() < ANSWER {
        let (got, buf) = tcp.recv(answer).await;
        answer = buf;
        if got.map_err(of_proxy)? == 0 {
            return Err(of_proxy(io::Error::new(io::ErrorKind::ConnectionReset, "it closed the connection without an answer")));
        }
    }
    match (answer.as_slice()[0], answer.as_slice()[1]) {
        (0, GRANTED) => Ok(tcp),
        (1.., _) => Err(of_proxy(io::Error::new(io::ErrorKind::InvalidData, "its answer is not one of SOCKS4"))),
        (_, code) => Err(of_proxy(io::Error::new(io::ErrorKind::ConnectionRefused, format!("it does not connect us to {server} (code {code})")))),
    }
}
