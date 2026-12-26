//! Completion-model I/O for UniProxy.
//!
//! [`Driver`] accepts operations (accept / recv / send / connect) tagged with a [`Token`]
//! and hands back [`Completion`]s with the result and the caller's buffer. Backends:
//! kqueue on macOS / FreeBSD, epoll on Linux (both emulate completions over readiness).
//! io_uring and IOCP plug into the same API later.
//!
//! This is the only crate in the workspace allowed to use `unsafe`; every block carries
//! a `SAFETY:` comment.

#![cfg(unix)]

mod sys;
pub mod board;
mod sockopt;
pub mod connect;
pub mod datagrams;
pub mod ferry;
pub mod file;
pub mod mem;
pub mod netns;
pub mod nice;
pub mod inbox;
pub mod inherit;
pub mod link;
mod md5;
mod notes;
pub mod path;
mod parting;
pub mod privs;
pub mod program;
pub mod rlimit;
pub mod sockbuf;
pub mod signal;
pub mod sock;
pub mod splice;
mod driver;
pub mod flow;
mod send;
pub mod unix;
mod readers;
pub mod vrrp;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod kqueue;
#[cfg(target_os = "linux")]
mod epoll;

pub use connect::ConnectOpts;
pub use driver::{ACCEPT_BATCH, Accepted, Completion, DATAGRAM_BATCH, Datagram, Driver, Notifier, Op, SockKey, Token};
pub use md5::Md5Key;
pub use parting::{Parting, may_mark};
pub use readers::ManyReaders;
pub use sock::Sock;

/// Effective user id of the process (0 = root).
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The name of this computer, as it was when somebody first asked.
pub fn hostname() -> Option<&'static str> {
    static NAME: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let ask = || {
        let mut buf = [0u8; 256];
        // SAFETY: `buf` is writable for the length that is passed.
        let r = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        // A name that is too long may come without the zero at its end.
        let end = buf.iter().position(|b| *b == 0).filter(|end| r == 0 && *end > 0)?;
        String::from_utf8(buf[..end].to_vec()).ok()
    };
    NAME.get_or_init(ask).as_deref()
}

/// CPUs the calling thread may run on, ascending. Linux only; `Unsupported` elsewhere.
#[cfg(target_os = "linux")]
pub fn allowed_cpus() -> std::io::Result<Vec<usize>> {
    // SAFETY: an all-zero cpu_set_t is a valid empty set; sched_getaffinity fills it below.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: pid 0 is the calling thread; `set` is a writable cpu_set_t and its size is passed.
    let r = unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut cpus = Vec::new();
    for cpu in 0..libc::CPU_SETSIZE as usize {
        // SAFETY: `cpu` is below CPU_SETSIZE, the capacity of `set`; the set is only read.
        if unsafe { libc::CPU_ISSET(cpu, &set) } {
            cpus.push(cpu);
        }
    }
    Ok(cpus)
}

/// Restricts the calling thread to CPU `cpu` (Linux only). Other threads are not affected.
#[cfg(target_os = "linux")]
pub fn pin_current_thread(cpu: usize) -> std::io::Result<()> {
    if cpu >= libc::CPU_SETSIZE as usize {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("CPU {cpu} is beyond CPU_SETSIZE")));
    }
    // SAFETY: an all-zero cpu_set_t is a valid empty set.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: `cpu` is below CPU_SETSIZE, the capacity of `set`.
    unsafe { libc::CPU_SET(cpu, &mut set) };
    // SAFETY: pid 0 is the calling thread; `set` is a valid cpu_set_t and its size is passed.
    let r = unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// CPU affinity is only implemented on Linux.
#[cfg(not(target_os = "linux"))]
pub fn allowed_cpus() -> std::io::Result<Vec<usize>> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// CPU affinity is only implemented on Linux.
#[cfg(not(target_os = "linux"))]
pub fn pin_current_thread(_cpu: usize) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Local time at Unix time `secs`: the offset from UTC in seconds (east positive) and the
/// zone's abbreviation, from the system time zone (TZ / /etc/localtime). UTC if it cannot be
/// determined.
pub fn local_zone(secs: i64) -> (i32, String) {
    let t: libc::time_t = secs as libc::time_t;
    // SAFETY: an all-zero tm is a valid out-parameter; localtime_r is the thread-safe variant
    // and only writes into it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers to a time_t and a tm we own.
    let r = unsafe { libc::localtime_r(&t, &mut tm) };
    if r.is_null() || tm.tm_zone.is_null() {
        return (0, "UTC".to_owned());
    }
    // SAFETY: not null, and a NUL-terminated string of the C library's zone data, which stays
    // in place unless the process changes TZ; nothing here does.
    let name = unsafe { std::ffi::CStr::from_ptr(tm.tm_zone) };
    (tm.tm_gmtoff as i32, name.to_string_lossy().into_owned())
}

/// The offset of [`local_zone`]. It changes twice a year at most, and whoever writes a log asks
/// for every line, so each thread looks it up once a minute.
pub fn utc_offset_secs(secs: i64) -> i32 {
    thread_local! {
        static LAST: std::cell::Cell<(i64, i32)> = const { std::cell::Cell::new((i64::MIN, 0)) };
    }
    let minute = secs.div_euclid(60);
    match LAST.get() {
        (at, offset) if at == minute => offset,
        _ => {
            let offset = look_up_offset(secs);
            LAST.set((minute, offset));
            offset
        }
    }
}

fn look_up_offset(secs: i64) -> i32 {
    let t: libc::time_t = secs as libc::time_t;
    // SAFETY: as in `local_zone`.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: as in `local_zone`.
    let r = unsafe { libc::localtime_r(&t, &mut tm) };
    if r.is_null() { 0 } else { tm.tm_gmtoff as i32 }
}

#[cfg(all(test, target_os = "linux"))]
mod affinity_tests {
    use super::{allowed_cpus, pin_current_thread};

    #[test]
    fn pinned_thread_sees_only_its_cpu() {
        let cpus = allowed_cpus().unwrap();
        assert!(!cpus.is_empty());
        let cpu = cpus[cpus.len() - 1];
        std::thread::spawn(move || {
            pin_current_thread(cpu).unwrap();
            assert_eq!(allowed_cpus().unwrap(), vec![cpu]);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn cpu_beyond_cpu_setsize_is_an_error() {
        assert!(pin_current_thread(1 << 20).is_err());
    }
}
