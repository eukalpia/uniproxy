//! What systemd is told of the process (`sd_notify`, for a service with `Type=notify`): that it serves,
//! that it stops, and with `WatchdogSec=` that the master still goes round. A master that hangs is
//! started again by systemd, as a worker that hangs is by the master.

use std::ffi::OsString;
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

const SOCKET: &str = "NOTIFY_SOCKET";
const EVERY: &str = "WATCHDOG_USEC";
const WHO: &str = "WATCHDOG_PID";

/// What is only for the process that systemd has started, and not for its workers.
pub(crate) const ENV: [&str; 3] = [SOCKET, EVERY, WHO];

pub(crate) struct Systemd {
    /// `None`: nobody wants to know.
    to: Option<(UnixDatagram, OsString)>,
    /// How often it wants to hear that this process is alive, and when it last has.
    every: Option<Duration>,
    last: Instant,
}

impl Systemd {
    pub(crate) fn from_env() -> Systemd {
        let to = std::env::var_os(SOCKET).filter(|name| !name.is_empty()).and_then(|name| {
            let socket = UnixDatagram::unbound().ok()?;
            socket.set_nonblocking(true).ok()?;
            Some((socket, name))
        });
        let own = std::env::var(WHO).map_or(true, |pid| pid == std::process::id().to_string());
        let asked = std::env::var(EVERY).ok().filter(|_| own).and_then(|us| us.parse().ok()).filter(|us| *us > 0);
        // (Three times in the time that it waits.)
        Systemd { to, every: asked.map(|us| Duration::from_micros(us) / 3), last: Instant::now() }
    }

    /// That it serves. This is the one word that has to arrive: without it the start counts as failed, and
    /// systemd ends the process. So it is worth to wait a moment while the queue of systemd is full.
    pub(crate) fn ready(&self) {
        if let Some((socket, name)) = &self.to {
            let _ = socket.set_nonblocking(false).and_then(|()| socket.set_write_timeout(Some(Duration::from_secs(5))));
            let _ = send(socket, b"READY=1", name);
            let _ = socket.set_nonblocking(true);
        }
    }

    /// `STOPPING=1`. Whether it arrives is not our business.
    pub(crate) fn tell(&self, state: &str) {
        if let Some((socket, name)) = &self.to {
            let _ = send(socket, state.as_bytes(), name);
        }
    }

    /// Says that this process is alive, when it is time to.
    pub(crate) fn alive(&mut self) {
        if self.every.is_some_and(|every| self.last.elapsed() >= every) {
            self.last = Instant::now();
            self.tell("WATCHDOG=1");
        }
    }

    /// For a process without a loop of its own to say it in.
    pub(crate) fn keep_telling(mut self) {
        if self.to.is_some() && self.every.is_some() {
            let _ = std::thread::Builder::new().name("uniproxy-systemd".into()).spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_millis(200));
                    self.alive();
                }
            });
        }
    }
}

fn send(socket: &UnixDatagram, state: &[u8], name: &OsString) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::ffi::OsStrExt;
        // A name that is no file.
        if let Some(name) = name.as_bytes().strip_prefix(b"@") {
            return socket.send_to_addr(state, &std::os::unix::net::SocketAddr::from_abstract_name(name)?);
        }
    }
    socket.send_to(state, name)
}
