//! The sockets behind it. Opening them and changing addresses takes `CAP_NET_RAW` and `CAP_NET_ADMIN`.

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::time::Duration;

use super::netlink::{self, Said};
use super::{Assigned, Interface, Packet};
use crate::Sock;
use crate::sockopt::bind_to_device;
use crate::sys::{self, cvt, cvt_size, setsockopt_int, setsockopt_val, uninterrupted, uninterrupted_io, would_block};

/// How long the system may take for an answer. (It gives it at once.)
const PATIENCE: Duration = Duration::from_secs(1);

/// A new socket that does not wait.
fn socket(domain: libc::c_int, kind: libc::c_int, protocol: libc::c_int) -> io::Result<Sock> {
    // SAFETY: socket(2) has no memory preconditions.
    let fd = cvt(unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, protocol) })?;
    // SAFETY: `fd` was just created and is owned by nobody else.
    Ok(unsafe { Sock::from_raw(fd) })
}

fn send_to<T>(fd: RawFd, bytes: &[u8], to: &T, len: usize) -> io::Result<()> {
    debug_assert!(len <= mem::size_of::<T>());
    let to: *const T = to;
    // SAFETY: `bytes` is readable for its length, and `to` for `len` bytes, which are not more than it has.
    uninterrupted(|| unsafe { libc::sendto(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL, to.cast(), len as libc::socklen_t) }).map(drop)
}

/// The interface with this name.
pub fn interface(name: &str) -> io::Result<Interface> {
    let any = socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    // SAFETY: a structure of numbers and pointers that nobody follows, for which zero is valid.
    let mut ask: libc::ifreq = unsafe { mem::zeroed() };
    // (The last byte stays zero.)
    if name.is_empty() || name.len() >= ask.ifr_name.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no interface can have this name"));
    }
    for (to, from) in ask.ifr_name.iter_mut().zip(name.as_bytes()) {
        *to = *from as libc::c_char;
    }
    let mut tell = |what: libc::c_ulong| {
        // SAFETY: these three requests read the name in `ask`, and write one number or address into it.
        cvt(unsafe { libc::ioctl(any.as_raw_fd(), what as _, &raw mut ask) })?;
        Ok::<_, io::Error>(ask.ifr_ifru)
    };
    // SAFETY: the system has written the number, and every content is valid for it.
    let index = unsafe { tell(libc::SIOCGIFINDEX)?.ifru_ifindex };
    // SAFETY: as above.
    let flags = libc::c_int::from(unsafe { tell(libc::SIOCGIFFLAGS)?.ifru_flags });
    // SAFETY: as above.
    let card = unsafe { tell(libc::SIOCGIFHWADDR)?.ifru_hwaddr };
    let mac = [0, 1, 2, 3, 4, 5].map(|i| card.sa_data[i] as u8);
    Ok(Interface {
        index: index as u32,
        up: flags & libc::IFF_UP != 0 && flags & libc::IFF_RUNNING != 0,
        mac: (card.sa_family == libc::ARPHRD_ETHER).then_some(mac),
    })
}

/// Takes the packets of one protocol that come on one interface.
#[derive(Debug)]
pub struct Receiver {
    sock: Sock,
    v6: bool,
}

impl Receiver {
    /// Those to `group`, and those to this machine alone.
    pub fn open(name: &str, index: u32, group: IpAddr, protocol: u8) -> io::Result<Receiver> {
        let v6 = group.is_ipv6();
        let sock = socket(if v6 { libc::AF_INET6 } else { libc::AF_INET }, libc::SOCK_RAW, protocol.into())?;
        let fd = sock.as_raw_fd();
        bind_to_device(fd, name)?;
        match group {
            IpAddr::V4(group) => {
                // Not those to groups that somebody else on this machine has joined.
                setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_ALL, 0)?;
                let join = libc::ip_mreqn {
                    imr_multiaddr: libc::in_addr { s_addr: u32::from_ne_bytes(group.octets()) },
                    imr_address: libc::in_addr { s_addr: 0 },
                    imr_ifindex: index as libc::c_int,
                };
                setsockopt_val(fd, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &join)?;
            }
            IpAddr::V6(group) => {
                let join = libc::ipv6_mreq { ipv6mr_multiaddr: libc::in6_addr { s6_addr: group.octets() }, ipv6mr_interface: index };
                setsockopt_val(fd, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &join)?;
                // The header does not come with the packet: what is needed of it is told beside.
                setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
                setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1)?;
            }
        }
        Ok(Receiver { sock, v6 })
    }

    /// The next packet, if there is one. What does not fit into `buf` is cut off.
    pub fn receive(&self, buf: &mut [u8]) -> io::Result<Option<Packet>> {
        let came = uninterrupted_io(|| if self.v6 { self.with_header(buf) } else { self.plain(buf) });
        match came {
            Err(e) if would_block(&e) => Ok(None),
            came => came.map(Some),
        }
    }

    fn plain(&self, buf: &mut [u8]) -> io::Result<Packet> {
        // SAFETY: `buf` is writable for its length.
        let len = cvt_size(unsafe { libc::recv(self.sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) })?;
        Ok(Packet::V4 { len })
    }

    fn with_header(&self, buf: &mut [u8]) -> io::Result<Packet> {
        // Room for the two things that are told beside; numbers, so that it lies as they must.
        let mut beside = [0u64; 16];
        let mut from = sys::zeroed_storage();
        let mut part = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        // SAFETY: a plain C structure for which all zeroes mean "nothing given".
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&raw mut from).cast();
        msg.msg_namelen = mem::size_of_val(&from) as libc::socklen_t;
        msg.msg_iov = &raw mut part;
        msg.msg_iovlen = 1;
        msg.msg_control = beside.as_mut_ptr().cast();
        msg.msg_controllen = mem::size_of_val(&beside) as _;
        // SAFETY: `msg` names three writable places with their lengths, and they outlive the call.
        let len = cvt_size(unsafe { libc::recvmsg(self.sock.as_raw_fd(), &raw mut msg, 0) })?;
        let (mut to, mut hops) = (Ipv6Addr::UNSPECIFIED, 0);
        // SAFETY: `msg` is as the system has left it, and its control part lies in `beside`.
        let mut next = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        while !next.is_null() {
            // SAFETY: a header that lies within `beside`, for that is what the two macros give.
            let head = unsafe { next.read_unaligned() };
            // SAFETY: as above; the data follow the header.
            let data = unsafe { libc::CMSG_DATA(next) };
            // SAFETY: only computes a length.
            let holds = |size: usize| head.cmsg_len as usize >= unsafe { libc::CMSG_LEN(size as libc::c_uint) } as usize;
            match (head.cmsg_level, head.cmsg_type) {
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) if holds(mem::size_of::<libc::in6_pktinfo>()) => {
                    // SAFETY: the message is long enough for this structure of bytes and numbers.
                    to = unsafe { data.cast::<libc::in6_pktinfo>().read_unaligned() }.ipi6_addr.s6_addr.into();
                }
                (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) if holds(mem::size_of::<libc::c_int>()) => {
                    // SAFETY: the message is long enough for this number.
                    let n = unsafe { data.cast::<libc::c_int>().read_unaligned() };
                    hops = u8::try_from(n).unwrap_or(0);
                }
                _ => {}
            }
            // SAFETY: `next` is a header of `msg`.
            next = unsafe { libc::CMSG_NXTHDR(&raw const msg, next) };
        }
        let from = match sys::sockaddr_to(&from)?.ip() {
            IpAddr::V6(from) => from,
            // (An address of IPv4 in one of IPv6: nobody speaks from there.)
            IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
        };
        Ok(Packet::V6 { len, from, to, hops })
    }
}

impl AsFd for Receiver {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.sock.as_fd()
    }
}

/// Sends packets of one protocol from one address of an interface, which routers do not pass on.
#[derive(Debug)]
pub struct Sender {
    sock: Sock,
    index: u32,
}

impl Sender {
    pub fn open(name: &str, index: u32, source: IpAddr, protocol: u8) -> io::Result<Sender> {
        /// "Network control" for the switches, and for the queue of this machine.
        const IMPORTANT: libc::c_int = 0xc0;
        const HOPS: libc::c_int = 255;
        let v6 = source.is_ipv6();
        let sock = socket(if v6 { libc::AF_INET6 } else { libc::AF_INET }, libc::SOCK_RAW, protocol.into())?;
        let fd = sock.as_raw_fd();
        bind_to_device(fd, name)?;
        // What comes here is read by nobody: it is to take as little room as possible.
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 0)?;
        if v6 {
            let options = [
                (libc::IPV6_MULTICAST_IF, index as libc::c_int),
                (libc::IPV6_MULTICAST_LOOP, 0),
                (libc::IPV6_MULTICAST_HOPS, HOPS),
                (libc::IPV6_UNICAST_HOPS, HOPS),
                (libc::IPV6_TCLASS, IMPORTANT),
            ];
            options.into_iter().try_for_each(|(option, value)| setsockopt_int(fd, libc::IPPROTO_IPV6, option, value))?;
        } else {
            let through = libc::ip_mreqn { imr_multiaddr: libc::in_addr { s_addr: 0 }, imr_address: libc::in_addr { s_addr: 0 }, imr_ifindex: index as libc::c_int };
            setsockopt_val(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &through)?;
            let options = [(libc::IP_MULTICAST_LOOP, 0), (libc::IP_MULTICAST_TTL, HOPS), (libc::IP_TTL, HOPS), (libc::IP_TOS, IMPORTANT)];
            options.into_iter().try_for_each(|(option, value)| setsockopt_int(fd, libc::IPPROTO_IP, option, value))?;
        }
        let sender = Sender { sock, index };
        let (storage, len) = sys::inet_from(&sender.at(source));
        // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
        cvt(unsafe { libc::bind(fd, (&raw const storage).cast(), len) })?;
        Ok(sender)
    }

    /// An address on the interface. (There is no port: the system wants to see 0 there.)
    fn at(&self, ip: IpAddr) -> SocketAddr {
        match ip {
            IpAddr::V4(_) => SocketAddr::new(ip, 0),
            IpAddr::V6(ip) => SocketAddrV6::new(ip, 0, 0, self.index).into(),
        }
    }

    pub fn send(&self, to: IpAddr, bytes: &[u8]) -> io::Result<()> {
        let (storage, len) = sys::inet_from(&self.at(to));
        send_to(self.sock.as_raw_fd(), bytes, &storage, len as usize)
    }
}

/// Tells the machines around where an address is.
#[derive(Debug)]
pub struct Announcer {
    arp: Option<Sock>,
    neighbours: Option<Sender>,
    index: u32,
}

impl Announcer {
    /// For addresses of the family of `own`, which is an address of this machine there.
    pub fn open(name: &str, index: u32, own: IpAddr) -> io::Result<Announcer> {
        /// Of the kernel, for [`libc::IPPROTO_ICMPV6`].
        const ICMPV6_FILTER: libc::c_int = 1;
        if own.is_ipv6() {
            let to = Sender::open(name, index, own, libc::IPPROTO_ICMPV6 as u8)?;
            // Of what comes, nothing is wanted.
            setsockopt_val(to.sock.as_raw_fd(), libc::IPPROTO_ICMPV6, ICMPV6_FILTER, &[u32::MAX; 8])?;
            return Ok(Announcer { arp: None, neighbours: Some(to), index });
        }
        // (With the protocol 0 nothing comes.)
        Ok(Announcer { arp: Some(socket(libc::AF_PACKET, libc::SOCK_DGRAM, 0)?), neighbours: None, index })
    }

    /// Sends a message of ARP to everybody.
    pub fn arp(&self, message: &[u8]) -> io::Result<()> {
        let Some(sock) = &self.arp else { return Err(io::ErrorKind::Unsupported.into()) };
        let mut to = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as libc::c_ushort,
            sll_protocol: (libc::ETH_P_ARP as u16).to_be(),
            sll_ifindex: self.index as libc::c_int,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 6,
            sll_addr: [0; 8],
        };
        to.sll_addr[..6].fill(0xff);
        send_to(sock.as_raw_fd(), message, &to, mem::size_of::<libc::sockaddr_ll>())
    }

    /// Sends a message of ICMPv6 to everybody. The system puts its checksum in.
    pub fn neighbours(&self, message: &[u8]) -> io::Result<()> {
        const EVERYBODY: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        self.neighbours.as_ref().ok_or(io::ErrorKind::Unsupported)?.send(EVERYBODY.into(), message)
    }
}

/// The addresses of the interfaces.
#[derive(Debug)]
pub struct Addresses {
    sock: Sock,
    seq: u32,
    /// For the answers: the system sends no more than 32 KB at once.
    buf: Vec<u8>,
}

impl Addresses {
    pub fn open() -> io::Result<Addresses> {
        let sock = socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE)?;
        // Lists of one interface only. (An older kernel does not know it, and lists all.)
        let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_GET_STRICT_CHK, 1);
        Ok(Addresses { sock, seq: 0, buf: vec![0; 64 * 1024] })
    }

    /// Sends a request, and gives every address that comes back to `each`.
    fn ask(&mut self, request: impl FnOnce(u32) -> Vec<u8>, mut each: impl FnMut(u32, Assigned)) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        let request = request(self.seq);
        let fd = self.sock.as_raw_fd();
        // SAFETY: `request` is readable for its length.
        uninterrupted(|| unsafe { libc::send(fd, request.as_ptr().cast(), request.len(), 0) })?;
        let began = std::time::Instant::now();
        loop {
            let left = PATIENCE.checked_sub(began.elapsed()).ok_or(io::ErrorKind::TimedOut)?;
            super::wait(&[self.sock.as_fd()], left)?;
            let buf = &mut self.buf;
            // SAFETY: `buf` is writable for its length. (With this flag the whole length of the message comes back.)
            let len = match uninterrupted(|| unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_TRUNC) }) {
                Err(e) if would_block(&e) => continue,
                len => len?,
            };
            let message = self.buf.get(..len).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the system has said too much at once"))?;
            for said in netlink::read(message, self.seq)? {
                match said {
                    Said::Address(index, address) => each(index, address),
                    Said::End(end) => return end.map_err(io::Error::from_raw_os_error),
                }
            }
        }
    }

    /// The addresses of one family that an interface has.
    pub fn list(&mut self, index: u32, v6: bool) -> io::Result<Vec<Assigned>> {
        let mut all = Vec::new();
        self.ask(|seq| netlink::list(seq, index, v6), |of, address| if of == index && address.ip.is_ipv6() == v6 { all.push(address) })?;
        Ok(all)
    }

    /// The interface has the address for so many seconds from now on, whether it has had it before or not.
    pub fn put(&mut self, index: u32, ip: IpAddr, prefix: u8, seconds: u32) -> io::Result<()> {
        self.ask(|seq| netlink::put(seq, index, ip, prefix, seconds), |_, _| {})
    }

    /// The interface does not have the address any more. No error if it has not had it.
    pub fn remove(&mut self, index: u32, ip: IpAddr, prefix: u8) -> io::Result<()> {
        let done = self.ask(|seq| netlink::remove(seq, index, ip, prefix), |_, _| {});
        match done {
            Err(e) if matches!(e.raw_os_error(), Some(libc::EADDRNOTAVAIL | libc::ENODEV | libc::ENXIO)) => Ok(()),
            done => done,
        }
    }

    /// Whether this process may change the addresses of the interface: takes one away that none has.
    pub fn may_change(&mut self, index: u32) -> io::Result<()> {
        self.remove(index, IpAddr::from([0, 0, 0, 0]), 32)
    }
}
