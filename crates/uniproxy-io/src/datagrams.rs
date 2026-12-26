//! Many datagrams with one system call, with the address of this machine that each was sent to, and
//! answers that leave from there.
//!
//! Linux gives several datagrams at a time (`recvmmsg`), and those of one sender that follow each other
//! in one piece (`UDP_GRO`); such a piece goes out with one call as well (`UDP_SEGMENT`). Their borders
//! are known all the way. Elsewhere it is one call for each.

use std::array;
use std::io;
use std::mem::{self, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::ptr;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

use crate::sock::Sock;
use crate::sys::{self, cvt, setsockopt_int, uninterrupted, would_block};

/// Pieces that one call receives.
const PIECES: usize = 32;
/// No piece is longer, nor is a datagram.
const LONGEST: usize = 64 * 1024;
/// Bytes for what the system says beside a piece: an address of each family and a length.
const NOTES: usize = 128;

/// Room for what one call receives. The system gives the memory page by page as it is used.
pub struct Room {
    bytes: Vec<u8>,
    pieces: [Piece; PIECES],
}

/// One datagram, or several of one sender.
#[derive(Clone, Copy)]
struct Piece {
    len: usize,
    each: usize,
    from: Option<SocketAddr>,
    to: Option<IpAddr>,
    whole: bool,
}

/// Datagrams of one sender, one after another.
#[derive(Debug, Clone, Copy)]
pub struct Datagrams<'a> {
    pub from: Option<SocketAddr>,
    /// The address of this machine that they were sent to, if the system has told it: answers come from there.
    pub to: Option<IpAddr>,
    pub bytes: &'a [u8],
    /// The length of each, but that the last one may be shorter.
    pub each: usize,
    /// False: the end of it is missing.
    pub whole: bool,
}

impl Datagrams<'_> {
    pub fn count(&self) -> usize {
        self.bytes.len().div_ceil(self.each.max(1)).max(1)
    }
}

/// Aligned as the system wants it.
#[repr(align(8))]
struct Notes([MaybeUninit<u8>; NOTES]);

impl Default for Room {
    fn default() -> Room {
        let empty = Piece { len: 0, each: 0, from: None, to: None, whole: true };
        Room { bytes: vec![0; PIECES * LONGEST], pieces: [empty; PIECES] }
    }
}

impl Room {
    /// Receives what is there. Tells how many pieces that is, at least one, and whether all has been taken.
    pub fn recv(&mut self, from: BorrowedFd<'_>) -> io::Result<(usize, bool)> {
        let mut names: [MaybeUninit<libc::sockaddr_storage>; PIECES] = [const { MaybeUninit::zeroed() }; PIECES];
        let mut notes: [Notes; PIECES] = [const { Notes([MaybeUninit::uninit(); NOTES]) }; PIECES];
        let mut rooms = self.bytes.as_chunks_mut::<LONGEST>().0.iter_mut();
        let mut parts: [libc::iovec; PIECES] = array::from_fn(|_| {
            let room: &mut [u8] = rooms.next().map_or(&mut [], |room| room);
            libc::iovec { iov_base: room.as_mut_ptr().cast(), iov_len: room.len() }
        });
        // SAFETY: zero is valid for these structures of numbers and pointers.
        let mut heads: [Head; PIECES] = unsafe { mem::zeroed() };
        for (i, head) in heads.iter_mut().enumerate() {
            let head = head_of(head);
            head.msg_name = names[i].as_mut_ptr().cast();
            head.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            head.msg_iov = &mut parts[i];
            head.msg_iovlen = 1;
            head.msg_control = notes[i].0.as_mut_ptr().cast();
            head.msg_controllen = NOTES as _;
        }
        // SAFETY: every head points to a name, a part and notes of the lengths it says, all of which live
        // until the end of this function; the parts are disjoint and belong to `self.bytes`.
        let got = unsafe { receive(from.as_raw_fd(), &mut heads) }?;
        for (i, head) in heads.iter_mut().enumerate().take(got) {
            let len = len_of(head);
            let head = head_of(head);
            // SAFETY: the storage was zero, which is valid, and the system may have written an address to it.
            let name = unsafe { names[i].assume_init_ref() };
            let from = if head.msg_namelen == 0 { None } else { sys::sockaddr_to(name).ok() };
            // SAFETY: the system has filled the head and the notes it points to.
            let (to, each) = unsafe { read_notes(head) };
            self.pieces[i] = Piece { len, each: each.unwrap_or(len), from, to, whole: head.msg_flags & libc::MSG_TRUNC == 0 };
        }
        Ok((got, got < PIECES))
    }

    /// The piece `i` of those that the last call has received.
    pub fn get(&self, i: usize) -> Datagrams<'_> {
        let Piece { len, each, from, to, whole } = self.pieces[i];
        let at = i * LONGEST;
        Datagrams { from, to, bytes: &self.bytes[at..at + len], each, whole }
    }
}

#[cfg(target_os = "linux")]
type Head = libc::mmsghdr;
#[cfg(not(target_os = "linux"))]
type Head = (libc::msghdr, usize);

fn head_of(head: &mut Head) -> &mut libc::msghdr {
    #[cfg(target_os = "linux")]
    return &mut head.msg_hdr;
    #[cfg(not(target_os = "linux"))]
    return &mut head.0;
}

fn len_of(head: &Head) -> usize {
    #[cfg(target_os = "linux")]
    return head.msg_len as usize;
    #[cfg(not(target_os = "linux"))]
    return head.1;
}

/// # Safety
/// All that the heads point to must be writable, for as long as they say.
#[cfg(target_os = "linux")]
unsafe fn receive(fd: RawFd, heads: &mut [Head]) -> io::Result<usize> {
    // SAFETY: as promised by the caller; `heads` is as long as the call is told.
    uninterrupted(|| unsafe { libc::recvmmsg(fd, heads.as_mut_ptr(), heads.len() as libc::c_uint, libc::MSG_DONTWAIT as _, ptr::null_mut()) as libc::ssize_t })
}

/// # Safety
/// All that the heads point to must be writable, for as long as they say.
#[cfg(not(target_os = "linux"))]
unsafe fn receive(fd: RawFd, heads: &mut [Head]) -> io::Result<usize> {
    for (i, (head, len)) in heads.iter_mut().enumerate() {
        // SAFETY: as promised by the caller.
        match uninterrupted(|| unsafe { libc::recvmsg(fd, head, libc::MSG_DONTWAIT) }) {
            Ok(n) => *len = n,
            // An error comes back with the next call, if it stays.
            Err(e) => return if i > 0 { Ok(i) } else { Err(e) },
        }
    }
    Ok(heads.len())
}

/// The address that a piece was sent to, and the length of each datagram in it.
///
/// # Safety
/// `head` must have been filled by the system.
unsafe fn read_notes(head: &libc::msghdr) -> (Option<IpAddr>, Option<usize>) {
    let (mut to, mut each) = (None, None);
    // SAFETY: the notes that `head` points to are whole ones of the system, and the macros stay within them.
    let mut note = unsafe { libc::CMSG_FIRSTHDR(head) };
    while !note.is_null() {
        // SAFETY: `note` is one of the notes, and its data are as long as its kind says; they need not be aligned.
        unsafe {
            let data = libc::CMSG_DATA(note);
            match ((*note).cmsg_level, (*note).cmsg_type) {
                #[cfg(not(target_os = "freebsd"))]
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info: libc::in_pktinfo = ptr::read_unaligned(data.cast());
                    let [asked, ours] = [info.ipi_addr, info.ipi_spec_dst].map(|a| Ipv4Addr::from(u32::from_be(a.s_addr)));
                    to = Some(if is_for_many(asked.into()) { ours } else { asked }.into()).filter(|ip: &IpAddr| !ip.is_unspecified());
                }
                #[cfg(target_os = "freebsd")]
                (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) => {
                    let addr: libc::in_addr = ptr::read_unaligned(data.cast());
                    to = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.s_addr)))).filter(|ip| !is_for_many(*ip));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info: libc::in6_pktinfo = ptr::read_unaligned(data.cast());
                    to = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr))).filter(|ip| !is_for_many(*ip));
                }
                #[cfg(target_os = "linux")]
                (libc::SOL_UDP, libc::UDP_GRO) => {
                    let len: libc::c_int = ptr::read_unaligned(data.cast());
                    each = usize::try_from(len).ok().filter(|n| *n > 0);
                }
                _ => {}
            }
            note = libc::CMSG_NXTHDR(head, note);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = &mut each;
    (to, each)
}

/// Whether several machines have taken what was sent to `ip`: no answer can come from there.
fn is_for_many(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// Has the system tell to which address of this machine each datagram was sent. That is to be said before the
/// socket is bound: of what comes earlier it is not known.
pub(crate) fn tell_where_to(s: &Sock, is_ipv6: bool) -> io::Result<()> {
    let fd = s.as_raw_fd();
    if is_ipv6 {
        return setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
    }
    #[cfg(target_os = "freebsd")]
    return setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, 1);
    #[cfg(not(target_os = "freebsd"))]
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)
}

/// Has the system give datagrams that follow each other in one piece, if it can: for a socket on which much
/// comes, and which a [`Room`] reads. A socket that somebody else has read before may still be set so.
pub fn take_in_pieces(_s: &Sock, _on: bool) {
    #[cfg(target_os = "linux")]
    let _ = setsockopt_int(_s.as_raw_fd(), libc::SOL_UDP, libc::UDP_GRO, _on.into());
}

/// A datagram that is too long for the way is cut by the system, as usual: whoever has had this socket
/// before may have wanted otherwise.
pub fn may_be_cut(s: &Sock) {
    let fd = s.as_raw_fd();
    #[cfg(target_os = "linux")]
    let options = [(libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_WANT), (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_WANT)];
    #[cfg(not(target_os = "linux"))]
    let options = [(libc::IPPROTO_IP, libc::IP_DONTFRAG, 0), (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)];
    // (One of them fits the socket.)
    for (level, option, value) in options {
        let _ = setsockopt_int(fd, level, option, value);
    }
}

/// Where datagrams go, on a socket that is not connected, and the address of this machine that they come
/// from.
#[derive(Debug, Clone, Copy)]
pub struct Way {
    pub to: SocketAddr,
    pub from: Option<IpAddr>,
}

impl Way {
    /// A socket of IPv6 that takes IPv4 as well wants to hear both addresses as those of IPv6.
    fn of_one_family(self) -> Way {
        match (self.to, self.from) {
            (SocketAddr::V4(to), Some(IpAddr::V6(_))) => Way { to: (to.ip().to_ipv6_mapped(), to.port()).into(), ..self },
            _ => self,
        }
    }
}

/// Sends datagrams of `each` bytes, the last of which may be shorter; no bytes are one empty datagram.
/// `way`: `None` on a connected socket. How many of them the system has taken: the others are lost. An
/// error if it has taken none.
pub fn send(on: BorrowedFd<'_>, way: Option<Way>, bytes: &[u8], each: usize) -> io::Result<usize> {
    let fd = on.as_raw_fd();
    if bytes.len() <= each {
        return send_piece(fd, way, bytes, None).map(|()| 1);
    }
    #[cfg(target_os = "linux")]
    if let Some(done) = send_at_once(fd, way, bytes, each) {
        return done;
    }
    let (mut sent, mut failed) = (0, None);
    for one in bytes.chunks(each.max(1)) {
        match send_piece(fd, way, one, None) {
            Ok(()) => sent += 1,
            // There is no room for the others either.
            Err(e) if would_block(&e) => {
                failed = Some(e);
                break;
            }
            Err(e) => failed = Some(e),
        }
    }
    match failed {
        Some(e) if sent == 0 => Err(e),
        _ => Ok(sent),
    }
}

/// Why a datagram was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// There is no room at the moment.
    Full,
    /// It is longer than the system sends on this way.
    TooLong,
    Other,
}

pub fn why(e: &io::Error) -> Why {
    match e.raw_os_error() {
        Some(libc::ENOBUFS | libc::ENOMEM) => Why::Full,
        Some(libc::EMSGSIZE) => Why::TooLong,
        _ if would_block(e) => Why::Full,
        _ => Why::Other,
    }
}

/// All datagrams of `bytes` with one call. `None`: that does not work here, and nothing was sent.
#[cfg(target_os = "linux")]
fn send_at_once(fd: RawFd, way: Option<Way>, bytes: &[u8], each: usize) -> Option<io::Result<usize>> {
    /// The network card cannot do its part of it.
    static CANNOT: AtomicBool = AtomicBool::new(false);
    let each = u16::try_from(each).ok().filter(|_| !CANNOT.load(Ordering::Relaxed))?;
    match send_piece(fd, way, bytes, Some(each)) {
        Ok(()) => Some(Ok(bytes.len().div_ceil(each.into()))),
        Err(e) => match e.raw_os_error() {
            Some(libc::EIO | libc::ENOPROTOOPT) => {
                CANNOT.store(true, Ordering::Relaxed);
                None
            }
            // They are too long for the way that they go: one by one the system cuts them.
            Some(libc::EINVAL | libc::EMSGSIZE) => None,
            _ => Some(Err(e)),
        },
    }
}

/// One call. `each`: the piece is to be cut into datagrams of so many bytes.
fn send_piece(fd: RawFd, way: Option<Way>, bytes: &[u8], each: Option<u16>) -> io::Result<()> {
    let mut part = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
    let mut notes = Notes([MaybeUninit::zeroed(); NOTES]);
    // SAFETY: zero is valid for this structure of numbers and pointers.
    let mut head: libc::msghdr = unsafe { mem::zeroed() };
    (head.msg_iov, head.msg_iovlen) = (&mut part, 1);
    let mut name = way.map(|way| sys::inet_from(&way.of_one_family().to));
    if let Some((name, len)) = &mut name {
        head.msg_name = ptr::from_mut(name).cast();
        head.msg_namelen = *len;
    }
    let from = way.and_then(|way| way.from);
    if from.is_some() || each.is_some() {
        head.msg_control = notes.0.as_mut_ptr().cast();
        head.msg_controllen = NOTES as _;
        let mut to = Writer { head: &head, next: ptr::null_mut(), used: 0 };
        // SAFETY: `head` points to notes that are all zero, with room for both of these.
        unsafe {
            match from {
                Some(IpAddr::V4(ip)) => write_origin(&mut to, ip),
                Some(IpAddr::V6(ip)) => {
                    let info = libc::in6_pktinfo { ipi6_addr: libc::in6_addr { s6_addr: ip.octets() }, ipi6_ifindex: 0 };
                    to.write(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info);
                }
                None => {}
            }
            #[cfg(target_os = "linux")]
            if let Some(each) = each {
                to.write(libc::SOL_UDP, libc::UDP_SEGMENT, each);
            }
        }
        let used = to.used;
        head.msg_controllen = used as _;
    }
    // SAFETY: `head` points to a name, a part and notes of the lengths it says; they live until the call is
    // over, which only reads them.
    let sent = uninterrupted(|| unsafe { libc::sendmsg(fd, &head, libc::MSG_DONTWAIT) });
    sent.map(drop)
}

/// # Safety
/// As for [`Writer::write`].
unsafe fn write_origin(to: &mut Writer<'_>, ip: Ipv4Addr) {
    let addr = libc::in_addr { s_addr: u32::from(ip).to_be() };
    // SAFETY: as promised by the caller.
    #[cfg(target_os = "freebsd")]
    unsafe {
        to.write(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, addr);
    }
    // SAFETY: as promised by the caller.
    #[cfg(not(target_os = "freebsd"))]
    unsafe {
        let info = libc::in_pktinfo { ipi_ifindex: 0, ipi_spec_dst: addr, ipi_addr: libc::in_addr { s_addr: 0 } };
        to.write(libc::IPPROTO_IP, libc::IP_PKTINFO, info);
    }
}

/// Writes notes for the system one after another.
struct Writer<'a> {
    head: &'a libc::msghdr,
    next: *mut libc::cmsghdr,
    used: usize,
}

impl Writer<'_> {
    /// # Safety
    /// The head must point to notes that were zero, with room for all that is written.
    unsafe fn write<T>(&mut self, level: libc::c_int, kind: libc::c_int, value: T) {
        let len = mem::size_of::<T>() as libc::c_uint;
        // SAFETY: the macros give places within the notes, as there is room by the promise of the caller. The
        // value need not be aligned.
        unsafe {
            self.next = if self.next.is_null() { libc::CMSG_FIRSTHDR(self.head) } else { libc::CMSG_NXTHDR(self.head, self.next) };
            assert!(!self.next.is_null() && self.used + libc::CMSG_SPACE(len) as usize <= NOTES, "no room for a note");
            (*self.next).cmsg_level = level;
            (*self.next).cmsg_type = kind;
            (*self.next).cmsg_len = libc::CMSG_LEN(len) as _;
            ptr::write_unaligned(libc::CMSG_DATA(self.next).cast(), value);
            self.used += libc::CMSG_SPACE(len) as usize;
        }
    }
}

/// Connects `s` to `addr`: from now on only what comes from there arrives.
pub(crate) fn connect(s: &Sock, addr: &SocketAddr) -> io::Result<()> {
    let (storage, len) = sys::inet_from(addr);
    // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
    cvt(unsafe { libc::connect(s.as_raw_fd(), ptr::from_ref(&storage).cast(), len) }).map(drop)
}
