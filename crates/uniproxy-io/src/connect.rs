//! Sockets that connect to somebody: where from, and with which options.

use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use uniproxy_addr::Addr;

use crate::sock::{self, Sock, StreamOpts};
use crate::{Md5Key, datagrams, md5, parting, sockbuf, sockopt, unix};

/// How a TCP connection is opened. A unix socket has none of these.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ConnectOpts {
    pub stream: StreamOpts,
    /// Where it comes from. `None`: the system decides.
    pub source: Option<Source>,
    /// The interface that it goes through, whatever the routes say (Linux).
    pub interface: Option<Box<str>>,
    /// The network namespace that it goes out of (Linux). `None`: that of the process.
    pub namespace: Option<Box<str>>,
    /// TCP Fast Open (Linux): the first bytes go with the first packet. The system then waits for
    /// these bytes, so it is only for a connection on which this side begins to speak at once.
    pub tfo: bool,
    /// The congestion control (Linux, FreeBSD).
    pub congestion: Option<Box<str>>,
    /// The password that signs the packets, for a server that takes no others (Linux).
    pub md5: Option<Md5Key>,
    /// What the packets are marked with, for the firewall and for routing: see
    /// [`may_mark`](crate::may_mark).
    pub mark: Option<u32>,
    /// The type of service.
    pub tos: Option<u8>,
}

/// The end of a connection that is ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Source {
    /// Port 0 is any, and so is the address `0.0.0.0` or `::`.
    pub addr: SocketAddr,
    /// The first and the last of the ports to choose from when `addr` names none (Linux 6.3).
    pub ports: Option<(u16, u16)>,
    /// The address may be one that this machine does not have (Linux): the answers come back only
    /// if the routes of the network bring them here.
    pub foreign: bool,
}

impl From<SocketAddr> for Source {
    fn from(addr: SocketAddr) -> Source {
        Source { addr, ports: None, foreign: false }
    }
}

/// An unconnected socket to connect to `addr`.
pub fn socket_for(addr: Addr, opts: &ConnectOpts) -> io::Result<Sock> {
    let made = match addr {
        Addr::Ip(addr) => tcp_for(&addr, opts),
        Addr::Unix(_) => unix::socket(),
    };
    made.map_err(of_its_kind)
}

/// The first half of [`socket_for`] where `opts` name a namespace: another thread makes the socket there, and
/// this one waits for it.
pub fn made_elsewhere(addr: &SocketAddr, namespace: &str) -> io::Result<Sock> {
    sock::raw_tcp_in(namespace, addr).map_err(of_its_kind)
}

/// The second half: `s`, which is to connect to `addr`, gets the options.
pub fn with_options(s: Sock, addr: &SocketAddr, opts: &ConnectOpts) -> io::Result<Sock> {
    sock::prepare_stream(s.as_raw_fd()).and_then(|()| prepared(s, addr, opts)).map_err(of_its_kind)
}

/// (These have no kind of their own.)
fn of_its_kind(e: io::Error) -> io::Error {
    match e.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS) => io::Error::new(io::ErrorKind::OutOfMemory, e),
        _ => e,
    }
}

/// A socket that exchanges datagrams with `addr` only: the system drops what others send. Of `opts` count
/// those that are not for TCP.
pub fn datagrams_to(addr: &SocketAddr, opts: &ConnectOpts) -> io::Result<Sock> {
    let open = || {
        let s = sock::for_datagrams(addr)?;
        opts.of_every_kind(&s, addr)?;
        datagrams::connect(&s, addr)?;
        Ok(s)
    };
    open().map_err(of_its_kind)
}

/// Whether a connection has failed for want of something here, and nothing is known of the other
/// side: no free port or descriptor, an address to come from that does not fit.
pub fn failed_here(e: &io::Error) -> bool {
    use io::ErrorKind::{AddrInUse, AddrNotAvailable, InvalidInput, OutOfMemory, QuotaExceeded, Unsupported};
    matches!(e.kind(), AddrInUse | AddrNotAvailable | InvalidInput | OutOfMemory | QuotaExceeded | Unsupported)
}

fn tcp_for(addr: &SocketAddr, opts: &ConnectOpts) -> io::Result<Sock> {
    match &opts.namespace {
        None => prepared(sock::tcp_for(addr)?, addr, opts),
        Some(name) => with_options(made_elsewhere(addr, name)?, addr, opts),
    }
}

fn prepared(s: Sock, addr: &SocketAddr, opts: &ConnectOpts) -> io::Result<Sock> {
    sock::apply_stream(&s, &opts.stream)?;
    let fd = s.as_raw_fd();
    sockbuf::apply_server(fd)?;
    if opts.tfo {
        sockopt::set_tfo_connect(fd)?;
    }
    if let Some(name) = &opts.congestion {
        sockopt::set_congestion(fd, name)?;
    }
    if let Some(key) = &opts.md5 {
        md5::sign_for(fd, key, addr.ip())?;
    }
    opts.of_every_kind(&s, addr)?;
    Ok(s)
}

impl ConnectOpts {
    /// Applies what is not for TCP alone to `s`, which is to connect to `to`.
    fn of_every_kind(&self, s: &Sock, to: &SocketAddr) -> io::Result<()> {
        let fd = s.as_raw_fd();
        if let Some(name) = &self.interface {
            sockopt::bind_to_device(fd, name)?;
        }
        // The first packet has them as well: it decides on the way of all the others.
        if let Some(mark) = self.mark {
            parting::set_mark(fd, mark)?;
        }
        if let Some(tos) = self.tos {
            parting::set_tos(fd, tos)?;
        }
        if let Some(source) = &self.source {
            source.take(s, to).map_err(|e| io::Error::new(e.kind(), format!("cannot connect from {}: {e}", source.addr)))?;
        }
        Ok(())
    }
}

impl Source {
    /// Makes it the address of `s`, which is to connect to `to`.
    fn take(&self, s: &Sock, to: &SocketAddr) -> io::Result<()> {
        let fd = s.as_raw_fd();
        if let Some((first, last)) = self.ports {
            sockopt::set_port_range(fd, first, last)?;
        }
        if self.addr.ip().is_unspecified() && self.addr.port() == 0 {
            return Ok(());
        }
        if self.addr.is_ipv4() != to.is_ipv4() {
            let why = format!("{to} is of the other version of IP");
            return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        }
        if self.foreign {
            // Without the right to do this the address must be one of ours, as `bind` will tell.
            let _ = sockopt::set_transparent(fd, to.is_ipv6());
        }
        sockopt::bind_source(fd, &self.addr)
    }
}

/// Whether this process may connect from an address that the machine does not have.
pub fn may_be_foreign() -> io::Result<()> {
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    sockopt::set_transparent(sock::tcp_for(&any)?.as_raw_fd(), false)
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::{SocketAddr, TcpListener, TcpStream};

    use super::*;

    /// A connection to `server`, made here and now.
    fn connected(server: &TcpListener, opts: &ConnectOpts) -> io::Result<(Sock, TcpStream)> {
        let to = server.local_addr().unwrap();
        let s = tcp_for(&to, opts)?;
        let (storage, len) = crate::sys::inet_from(&to);
        // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
        let r = unsafe { libc::connect(s.as_raw_fd(), &storage as *const _ as *const libc::sockaddr, len) };
        let e = io::Error::last_os_error();
        if r != 0 && e.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(e);
        }
        Ok((s, server.accept()?.0))
    }

    fn peer(of: &TcpListener, opts: &ConnectOpts) -> SocketAddr {
        connected(of, opts).unwrap().1.peer_addr().unwrap()
    }

    fn from(source: impl Into<Source>) -> ConnectOpts {
        ConnectOpts { source: Some(source.into()), ..ConnectOpts::default() }
    }

    #[test]
    fn a_connection_comes_from_the_address_and_port_it_is_told() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        // A free port.
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert_eq!(peer(&server, &from(port)), port);
        for any in [[127, 0, 0, 1], [0, 0, 0, 0]] {
            assert_eq!(peer(&server, &from(SocketAddr::from((any, 0)))).ip(), port.ip());
        }
    }

    #[test]
    fn an_address_that_cannot_be_is_an_error_that_names_it() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let e = connected(&server, &from("[::1]:0".parse::<SocketAddr>().unwrap())).unwrap_err();
        assert!(failed_here(&e) && e.to_string().starts_with("cannot connect from [::1]:0: 127.0.0.1:"), "{e}");
        // Of a block for examples in documents.
        let e = connected(&server, &from("192.0.2.1:0".parse::<SocketAddr>().unwrap())).unwrap_err();
        assert!(failed_here(&e) && e.to_string().contains("192.0.2.1"), "{e}");
    }

    /// With the port chosen when it connects, one address serves any number of servers at once.
    #[cfg(target_os = "linux")]
    #[test]
    fn connections_to_different_servers_can_share_a_port() {
        let servers = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let few = Source { ports: Some((41_000, 41_000)), ..SocketAddr::from(([127, 0, 0, 1], 0)).into() };
        let first = match connected(&servers[0], &from(few)) {
            Ok(first) => first,
            // Linux before 6.3.
            Err(e) => return assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{e}"),
        };
        let second = connected(&servers[1], &from(few)).unwrap();
        for (_, client) in [&first, &second] {
            assert_eq!(client.peer_addr().unwrap().port(), 41_000);
        }
        // To the same server there is no other port.
        assert_eq!(connected(&servers[0], &from(few)).unwrap_err().kind(), io::ErrorKind::AddrNotAvailable);
    }

    /// 127.0.0.2 belongs to every Linux, so no right is needed for it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_foreign_address_that_is_ours_after_all_needs_no_right() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let source = Source { foreign: true, ..SocketAddr::from(([127, 0, 0, 2], 0)).into() };
        assert_eq!(peer(&server, &from(source)).ip().to_string(), "127.0.0.2");
        let nobody = Source { foreign: true, ..SocketAddr::from(([192, 0, 2, 1], 0)).into() };
        let bound = tcp_for(&server.local_addr().unwrap(), &from(nobody));
        assert_eq!(bound.is_ok(), may_be_foreign().is_ok(), "{bound:?}");
    }

    #[test]
    fn the_packets_are_what_they_are_told_to_be_from_the_first_one_on() {
        let to = SocketAddr::from(([127, 0, 0, 1], 1));
        let s = tcp_for(&to, &ConnectOpts { tos: Some(0x20), ..ConnectOpts::default() }).unwrap();
        assert_eq!(crate::sys::getsockopt_int(s.as_raw_fd(), libc::IPPROTO_IP, libc::IP_TOS).unwrap(), 0x20);
        let marked = tcp_for(&to, &ConnectOpts { mark: Some(7), ..ConnectOpts::default() });
        assert_eq!(marked.is_ok(), crate::may_mark().is_ok());
    }

    #[test]
    fn the_options_are_those_of_the_socket() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        for nolinger in [false, true] {
            let stream = StreamOpts { nolinger, ..StreamOpts::default() };
            let (ours, mut theirs) = connected(&server, &ConnectOpts { stream, ..ConnectOpts::default() }).unwrap();
            drop(ours);
            let end = theirs.read(&mut [0]).map_err(|e| e.kind());
            assert_eq!(end, if nolinger { Err(io::ErrorKind::ConnectionReset) } else { Ok(0) });
        }
    }
}
