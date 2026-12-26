//! Thin syscall helpers shared by sockets and pollers.

use std::io;
use std::mem::{self, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::RawFd;

use uniproxy_addr::{Addr, Kind, UnixAddr};

/// Turns a `-1` syscall result into `io::Error::last_os_error()`.
pub(crate) fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r == -1 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

pub(crate) fn cvt_size(r: libc::ssize_t) -> io::Result<usize> {
    if r == -1 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
}

/// The result of a system call, made again if a signal interrupts it.
pub(crate) fn uninterrupted(mut call: impl FnMut() -> libc::ssize_t) -> io::Result<usize> {
    uninterrupted_io(|| cvt_size(call()))
}

/// The same for a call that is wrapped already.
pub(crate) fn uninterrupted_io<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
}

pub(crate) fn would_block(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
}

/// Only macOS lacks `SOCK_NONBLOCK | SOCK_CLOEXEC` / `accept4`.
#[cfg(target_os = "macos")]
pub(crate) fn set_nonblock_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: plain fcntl calls on a descriptor the caller owns.
    unsafe {
        let fl = cvt(libc::fcntl(fd, libc::F_GETFL))?;
        cvt(libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK))?;
        let fdfl = cvt(libc::fcntl(fd, libc::F_GETFD))?;
        cvt(libc::fcntl(fd, libc::F_SETFD, fdfl | libc::FD_CLOEXEC))?;
    }
    Ok(())
}

pub(crate) fn setsockopt_int(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: libc::c_int) -> io::Result<()> {
    // SAFETY: `v` lives for the duration of the call and the length matches its type.
    cvt(unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &v as *const libc::c_int as *const libc::c_void,
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    })
    .map(drop)
}

/// `setsockopt` with a plain value (a `struct linger`, a `c_int`, ...).
pub(crate) fn setsockopt_val<T>(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: &T) -> io::Result<()> {
    // SAFETY: `v` lives for the duration of the call; the length is the size of `T`.
    cvt(unsafe {
        libc::setsockopt(fd, level, opt, v as *const T as *const libc::c_void, mem::size_of::<T>() as libc::socklen_t)
    })
    .map(drop)
}

/// `setsockopt` with a byte string (a name).
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) fn setsockopt_bytes(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: &[u8]) -> io::Result<()> {
    // SAFETY: the pointer and length describe `v`, which lives for the duration of the call.
    cvt(unsafe { libc::setsockopt(fd, level, opt, v.as_ptr().cast(), v.len() as libc::socklen_t) }).map(drop)
}

pub(crate) fn getsockopt_int(fd: RawFd, level: libc::c_int, opt: libc::c_int) -> io::Result<libc::c_int> {
    let mut v: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v`/`len` are valid for writes of the advertised size.
    cvt(unsafe { libc::getsockopt(fd, level, opt, &mut v as *mut libc::c_int as *mut libc::c_void, &mut len) })?;
    Ok(v)
}

/// Encodes `addr` as a `sockaddr_storage` plus the length to pass to the kernel.
pub(crate) fn sockaddr_from(addr: &Addr) -> io::Result<(libc::sockaddr_storage, libc::socklen_t)> {
    match addr {
        Addr::Ip(a) => Ok(inet_from(a)),
        Addr::Unix(a) => unix_from(*a),
    }
}

/// Where the name begins in a `sockaddr_un`.
const UNIX_NAME: usize = mem::offset_of!(libc::sockaddr_un, sun_path);

fn unix_from(addr: UnixAddr) -> io::Result<(libc::sockaddr_storage, libc::socklen_t)> {
    if addr.kind() != Kind::File && !cfg!(target_os = "linux") {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "only Linux has unix sockets without a file"));
    }
    let mut storage = zeroed_storage();
    // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_un.
    let sun = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_un) };
    sun.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // A zero byte comes after a path, and before a name that is not one.
    let at = usize::from(addr.kind() != Kind::File);
    let name = addr.name().as_bytes();
    if name.len() + 1 > sun.sun_path.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (to, from) in sun.sun_path[at..].iter_mut().zip(name) {
        *to = *from as libc::c_char;
    }
    let len = match addr.kind() {
        Kind::Padded => mem::size_of::<libc::sockaddr_un>(),
        Kind::File | Kind::Abstract => UNIX_NAME + name.len() + 1,
    };
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        sun.sun_len = len as u8;
    }
    Ok((storage, len as libc::socklen_t))
}

pub(crate) fn inet_from(addr: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is a valid value.
    let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in.
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) };
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            {
                sin.sin_len = mem::size_of::<libc::sockaddr_in>() as u8;
            }
            mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in6.
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_addr = libc::in6_addr { s6_addr: a.ip().octets() };
            sin6.sin6_flowinfo = a.flowinfo();
            sin6.sin6_scope_id = a.scope_id();
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            {
                sin6.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
            }
            mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

/// The name in a kernel-filled `sockaddr_storage` of `len` bytes, if it is a unix socket with a
/// name that we have given it ourselves.
pub(crate) fn unix_to(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<UnixAddr> {
    if libc::c_int::from(storage.ss_family) != libc::AF_UNIX {
        return None;
    }
    // SAFETY: the family says the storage holds a sockaddr_un, and all of the storage is
    // initialized, whatever part of it the kernel has filled.
    let sun = unsafe { &*(storage as *const _ as *const libc::sockaddr_un) };
    let len = (len as usize).checked_sub(UNIX_NAME)?.min(sun.sun_path.len());
    let name: Vec<u8> = sun.sun_path[..len].iter().map(|c| *c as u8).collect();
    let known = |kind, name: &[u8]| UnixAddr::known(kind, std::str::from_utf8(name).ok()?);
    let until_zero = |b: &[u8]| b.iter().position(|b| *b == 0).unwrap_or(b.len());
    match name.split_first()? {
        (0, name) if name.len() + 1 == sun.sun_path.len() => known(Kind::Padded, &name[..until_zero(name)]),
        (0, name) => known(Kind::Abstract, name),
        _ => known(Kind::File, &name[..until_zero(&name)]),
    }
}

/// Decodes a kernel-filled `sockaddr_storage`. An IPv4 client of a dual-stack socket has the same address as
/// on an IPv4 socket.
pub(crate) fn sockaddr_to(storage: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
    let addr = inet_to(storage)?;
    Ok(match addr.ip() {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(addr, |ip| (ip, addr.port()).into()),
        IpAddr::V4(_) => addr,
    })
}

/// The address as [`inet_from`] has encoded it.
pub(crate) fn inet_to(storage: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: the family says the storage holds a sockaddr_in.
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sin.sin_port))))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says the storage holds a sockaddr_in6.
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        f => Err(io::Error::new(io::ErrorKind::InvalidData, format!("unsupported address family {f}"))),
    }
}

pub(crate) fn zeroed_storage() -> libc::sockaddr_storage {
    // SAFETY: an all-zero sockaddr_storage is a valid value.
    unsafe { MaybeUninit::zeroed().assume_init() }
}
