//! Unix sockets: how a listener takes its name and gives it back.

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use uniproxy_addr::{Addr, UnixAddr};

use crate::file::socket::SocketName;
use crate::sock::{ListenOpts, Sock, new_socket};
use crate::sys::{self, cvt};

/// Who may connect to a listener that is a file. Linux and macOS ask for the right to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub mode: u32,
    /// The owner and the group. `None`: those of this process.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// The owner and the group, and nobody else.
impl Default for Access {
    fn default() -> Access {
        Access { mode: 0o660, uid: None, gid: None }
    }
}

/// An unconnected unix socket.
pub fn socket() -> io::Result<Sock> {
    new_socket(libc::AF_UNIX)
}

/// Creates a listening socket called `at`. A file that a listener has left behind is replaced;
/// one that somebody listens on, or that is something else, is not.
pub(crate) fn listen(at: UnixAddr, opts: &ListenOpts) -> io::Result<Sock> {
    let name = at.path().map(SocketName::at).transpose()?;
    if let Some(name) = &name {
        make_room(name, at)?;
    }
    let s = socket()?;
    let (storage, len) = sys::sockaddr_from(&at.into())?;
    // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
    cvt(unsafe { libc::bind(s.as_raw_fd(), (&raw const storage).cast(), len) })?;
    // The system has gone the way to the directory once more: it wants a path, which is then the socket's name for
    // everybody. If that leads elsewhere by now, the socket is not where it should be, and nobody is to come in.
    if let Some((name, path)) = name.as_ref().zip(at.path()) {
        name.is_what_stands_at(path)?;
    }
    let listening = || {
        if let Some(name) = &name {
            // Nobody can connect before `listen`: so nobody comes in before the rights are right.
            name.set_access(opts.access.uid, opts.access.gid, opts.access.mode)?;
        }
        // SAFETY: listen(2) has no memory preconditions.
        cvt(unsafe { libc::listen(s.as_raw_fd(), opts.backlog) }).map(drop)
    };
    if let Err(e) = listening() {
        let _ = name.map(|name| name.remove(None));
        return Err(e);
    }
    Ok(s)
}

fn make_room(name: &SocketName, at: UnixAddr) -> io::Result<()> {
    if !name.is_taken()? {
        return Ok(());
    }
    match connect(&socket()?, at) {
        // Nobody listens there any more.
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && !is_full(&e) => name.remove(None),
        Ok(()) => Err(io::ErrorKind::AddrInUse.into()),
        Err(e) if is_full(&e) => Err(io::ErrorKind::AddrInUse.into()),
        Err(e) => Err(e),
    }
}

/// Connects `s` at once or not at all: a unix socket has no way in between.
pub(crate) fn connect(s: &Sock, at: UnixAddr) -> io::Result<()> {
    let (storage, len) = sys::sockaddr_from(&at.into())?;
    loop {
        // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
        match cvt(unsafe { libc::connect(s.as_raw_fd(), (&raw const storage).cast(), len) }) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // Linux; other systems refuse.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(io::Error::new(io::ErrorKind::ConnectionRefused, QueueFull)),
            Err(e) => return Err(e),
        }
    }
}

#[derive(Debug)]
struct QueueFull;

impl std::fmt::Display for QueueFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "too many connections wait there already")
    }
}

impl std::error::Error for QueueFull {}

fn is_full(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<QueueFull>())
}

/// The file of a listening unix socket. It is removed when this is dropped, unless another one
/// has taken its place.
#[derive(Debug)]
pub struct SocketFile {
    path: PathBuf,
    /// The device and the inode.
    id: (u64, u64),
}

impl SocketFile {
    /// The file of the listener at `addr`; `None` if it has none.
    pub fn of(addr: Addr) -> Option<SocketFile> {
        let path = addr.unix()?.path()?;
        Some(SocketFile { path: path.to_owned(), id: id(path)? })
    }
}

fn id(path: &Path) -> Option<(u64, u64)> {
    let m = fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_socket())?;
    Some((m.dev(), m.ino()))
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        // What stays is replaced by the next listener.
        let _ = SocketName::at(&self.path).and_then(|name| name.remove(Some(self.id)));
    }
}
