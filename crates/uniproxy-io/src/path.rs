//! What the system knows of the way to the peer of a TCP connection: the state that it keeps
//! (`TCP_INFO`), and the first packet of the peer, if the listener was told to save it.

use std::mem;
use std::os::fd::{AsRawFd, RawFd};

use crate::Sock;
use crate::sys::cvt;

/// The state of the way to a peer. A value is missing if the system does not tell it. Times are in
/// microseconds, the others are numbers of packets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PathState {
    /// The mean time to the peer and back, and how much it varies.
    pub rtt: Option<u32>,
    pub rtt_var: Option<u32>,
    /// Sent, and not confirmed yet.
    pub unacked: Option<u32>,
    /// Confirmed although something before them is missing.
    pub sacked: Option<u32>,
    pub lost: Option<u32>,
    /// Sent again, and not confirmed yet.
    pub retrans: Option<u32>,
    pub fackets: Option<u32>,
    /// How far packets may be out of order before one of them counts as lost.
    pub reordering: Option<u32>,
}

/// What the system may write into.
///
/// # Safety
/// Every content is valid for the type.
unsafe trait Plain {}

// SAFETY: bytes.
#[cfg(target_os = "linux")]
unsafe impl<const N: usize> Plain for [u8; N] {}
// SAFETY: a structure of integers.
#[cfg(target_os = "linux")]
unsafe impl Plain for libc::tcp_info {}
// SAFETY: a structure of integers.
#[cfg(target_os = "macos")]
unsafe impl Plain for libc::tcp_connection_info {}

/// Fills `value` with an option of a socket, and says how many bytes that are.
fn option<T: Plain>(fd: RawFd, name: libc::c_int, value: &mut T) -> Option<usize> {
    let mut len = mem::size_of::<T>() as libc::socklen_t;
    // SAFETY: `value` is writable for its size, which is passed, and every content is valid.
    cvt(unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, name, (value as *mut T).cast(), &mut len) }).ok()?;
    Some(len as usize)
}

/// The state of a connected TCP socket. Nothing is known of other sockets.
pub fn state(s: &Sock) -> PathState {
    state_of(s.as_raw_fd()).unwrap_or_default()
}

#[cfg(target_os = "linux")]
pub(crate) fn state_of(fd: RawFd) -> Option<PathState> {
    // SAFETY: the structure consists of integers, for which zero is valid.
    let mut info: libc::tcp_info = unsafe { mem::zeroed() };
    option(fd, libc::TCP_INFO, &mut info)?;
    Some(PathState {
        rtt: Some(info.tcpi_rtt),
        rtt_var: Some(info.tcpi_rttvar),
        unacked: Some(info.tcpi_unacked),
        sacked: Some(info.tcpi_sacked),
        lost: Some(info.tcpi_lost),
        retrans: Some(info.tcpi_retrans),
        fackets: Some(info.tcpi_fackets),
        reordering: Some(info.tcpi_reordering),
    })
}

/// macOS tells the times only, in milliseconds.
#[cfg(target_os = "macos")]
pub(crate) fn state_of(fd: RawFd) -> Option<PathState> {
    // SAFETY: the structure consists of integers, for which zero is valid.
    let mut info: libc::tcp_connection_info = unsafe { mem::zeroed() };
    option(fd, libc::TCP_CONNECTION_INFO, &mut info)?;
    Some(PathState {
        rtt: Some(info.tcpi_srtt.saturating_mul(1000)),
        rtt_var: Some(info.tcpi_rttvar.saturating_mul(1000)),
        ..PathState::default()
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn state_of(_: RawFd) -> Option<PathState> {
    None
}

/// The longest first packet: headers of Ethernet with two VLANs, IPv6 with extensions, and TCP.
#[cfg(target_os = "linux")]
const LONGEST_SYN: usize = 512;

/// The headers of the first packet of the peer. The system gives them away once: afterwards it has
/// forgotten them.
#[cfg(target_os = "linux")]
pub(crate) fn saved_syn_of(fd: RawFd) -> Option<Vec<u8>> {
    let mut bytes = [0u8; LONGEST_SYN];
    let len = option(fd, libc::TCP_SAVED_SYN, &mut bytes)?;
    (len > 0).then(|| bytes[..len.min(LONGEST_SYN)].to_vec())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn saved_syn_of(_: RawFd) -> Option<Vec<u8>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::OwnedFd;

    #[test]
    fn a_connection_that_has_been_used_has_a_round_trip_time() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        for _ in 0..20 {
            client.write_all(b"ping").unwrap();
            server.read_exact(&mut [0; 4]).unwrap();
            server.write_all(b"pong").unwrap();
            client.read_exact(&mut [0; 4]).unwrap();
        }
        let state = state(&Sock::from(OwnedFd::from(server)));
        // On one machine it may be less than the millisecond that macOS counts in.
        assert!(state.rtt.is_some_and(|us| us < 1_000_000 && (us > 0 || cfg!(target_os = "macos"))), "{state:?}");
        assert!(state.rtt_var.is_some());
        assert_eq!(state.lost, cfg!(target_os = "linux").then_some(0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_first_packet_is_given_once_if_it_was_saved() {
        use crate::sock::{self, ListenOpts, SynFrom};
        use std::os::fd::AsFd;
        let accepted = |save_syn| {
            let listener = sock::listen("127.0.0.1:0".parse().unwrap(), ListenOpts { save_syn, ..ListenOpts::default() }).unwrap();
            let listener = TcpListener::from(listener.as_fd().try_clone_to_owned().unwrap());
            listener.set_nonblocking(false).unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (listener.accept().unwrap().0, client)
        };
        let (server, client) = accepted(Some(SynFrom::Ip));
        let syn = saved_syn_of(server.as_raw_fd()).unwrap();
        // IPv4 without options, and then TCP from the port of the client.
        assert_eq!(syn[0], 0x45);
        assert_eq!(syn[20..22], client.local_addr().unwrap().port().to_be_bytes());
        assert_eq!(saved_syn_of(server.as_raw_fd()), None);
        assert_eq!(saved_syn_of(accepted(None).0.as_raw_fd()), None);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_first_packet_cannot_be_saved_elsewhere() {
        use crate::sock::{self, ListenOpts, SynFrom};
        let opts = ListenOpts { save_syn: Some(SynFrom::Ip), ..ListenOpts::default() };
        let e = sock::listen("127.0.0.1:0".parse().unwrap(), opts).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn nothing_is_known_of_a_socket_that_is_not_tcp() {
        let (one, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(state(&Sock::from(OwnedFd::from(one))), PathState::default());
    }
}
