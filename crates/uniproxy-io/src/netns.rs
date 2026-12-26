//! Sockets in another network namespace of this machine (Linux), called as `ip netns` calls it.
//!
//! A socket belongs to the namespace that its thread is in when it is made, and stays there. So each
//! namespace has a thread here that goes into it while the process has the right to, and never leaves: it
//! makes the sockets, and nobody needs that right any more. The options are set by whoever wants the socket.

use std::io;

use crate::sock::Sock;

/// Whether a namespace can be called this: it is the name of a file.
pub fn is_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && !matches!(name, "." | "..") && !name.contains(['/', '\0'])
}

/// Goes into the namespace `name`, for the sockets that will be wanted there. It takes the right to do so
/// (`CAP_SYS_ADMIN`), and does nothing if that has been done.
pub fn enter(name: &str) -> io::Result<()> {
    system::enter(name)
}

/// A new socket in the namespace `name`. Waits for the thread there, which has nothing else to do.
pub(crate) fn socket(name: &str, domain: libc::c_int, kind: libc::c_int) -> io::Result<Sock> {
    system::socket(name, domain, kind)
}

#[cfg(target_os = "linux")]
mod system {
    use std::collections::HashMap;
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::sync::mpsc::{Sender, SyncSender, sync_channel};
    use std::sync::{Mutex, PoisonError, mpsc};

    use super::is_name;
    use crate::sock::{self, Sock};

    /// Where `ip netns` keeps them.
    const NAMED: &str = "/var/run/netns";

    struct Wish {
        domain: libc::c_int,
        kind: libc::c_int,
        done: SyncSender<io::Result<Sock>>,
    }

    /// The threads, by the names of their namespaces. As many as the configuration has names.
    static THREADS: Mutex<Option<HashMap<String, Sender<Wish>>>> = Mutex::new(None);

    pub fn enter(name: &str) -> io::Result<()> {
        there(name).map(drop)
    }

    pub fn socket(name: &str, domain: libc::c_int, kind: libc::c_int) -> io::Result<Sock> {
        let (done, made) = sync_channel(1);
        let gone = || io::Error::other(format!("network namespace {name}: its thread has ended"));
        there(name)?.send(Wish { domain, kind, done }).map_err(|_| gone())?;
        made.recv().map_err(|_| gone())?
    }

    fn there(name: &str) -> io::Result<Sender<Wish>> {
        let mut threads = THREADS.lock().unwrap_or_else(PoisonError::into_inner);
        let threads = threads.get_or_insert_default();
        if let Some(thread) = threads.get(name) {
            return Ok(thread.clone());
        }
        let thread = start(name).map_err(|e| {
            let hint = match e.kind() {
                io::ErrorKind::PermissionDenied => " (it takes root, or CAP_SYS_ADMIN, to go there)",
                io::ErrorKind::NotFound => " (`ip netns list` shows those that there are)",
                _ => "",
            };
            io::Error::new(e.kind(), format!("network namespace {name}: {e}{hint}"))
        })?;
        threads.insert(name.to_owned(), thread.clone());
        Ok(thread)
    }

    fn start(name: &str) -> io::Result<Sender<Wish>> {
        if !is_name(name) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let namespace = File::open(format!("{NAMED}/{name}"))?;
        let (wishes, to_do) = mpsc::channel::<Wish>();
        let (entered, is_there) = sync_channel(1);
        let run = move || {
            // SAFETY: an open file and a number. Only this thread goes there.
            let went = match unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            };
            drop(namespace);
            let stays = went.is_ok();
            let _ = entered.send(went);
            if stays {
                to_do.iter().for_each(|w| _ = w.done.send(sock::new_socket_here(w.domain, w.kind)));
            }
        };
        std::thread::Builder::new().name("uniproxy-netns".into()).stack_size(128 * 1024).spawn(run)?;
        is_there.recv().map_err(|_| io::Error::other("its thread has ended"))??;
        Ok(wishes)
    }
}

#[cfg(not(target_os = "linux"))]
mod system {
    use std::io;

    use crate::sock::Sock;

    pub fn enter(name: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, format!("network namespace {name}: only Linux has them")))
    }

    pub fn socket(name: &str, _: libc::c_int, _: libc::c_int) -> io::Result<Sock> {
        enter(name)?;
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_that_of_a_file_and_leads_nowhere_else() {
        assert!(is_name("blue") && is_name("a.b-c_1"));
        assert!(["", ".", "..", "../x", "a/b", "a\0b"].into_iter().all(|n| !is_name(n)));
        assert!(!is_name(&"x".repeat(256)));
    }

    #[test]
    fn one_that_is_not_there_is_an_error_that_names_it() {
        let e = enter("uniproxy-has-no-such").unwrap_err();
        assert!(e.to_string().contains("uniproxy-has-no-such"), "{e}");
        assert!(socket("uniproxy-has-no-such", libc::AF_INET, libc::SOCK_STREAM).is_err());
    }
}
