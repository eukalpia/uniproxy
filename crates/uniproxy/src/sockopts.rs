//! Socket options from the configuration: the listener options the master sets when it opens
//! a socket, the connection options of accepted sockets, and the options of connections to
//! servers. [`check`] asks the system about all of them at load, so an option it refuses fails
//! the configuration with its name instead of failing later, per connection.

use std::io;
use std::net::SocketAddr;

use uniproxy_config::Config;
use uniproxy_config::model::{Address, ListenOptions, TcpKeepAlive, TcpListener};
use uniproxy_io::sock::{self, KeepAlive, ListenOpts, StreamOpts};
use uniproxy_rt::note;

/// Seconds for a keep-alive setting (the config keeps these at least one second).
fn keepalive(k: &TcpKeepAlive) -> KeepAlive {
    KeepAlive {
        idle: k.idle.map(|d| d.as_secs() as u32),
        interval: k.interval.map(|d| d.as_secs() as u32),
        count: k.count,
    }
}

/// The address and socket options of a listener. `:80` means every address of the machine, IPv6
/// and IPv4 in one socket (IPv4 only where the system has no IPv6).
pub(crate) fn listener(address: &Address, o: &ListenOptions) -> Result<(SocketAddr, ListenOpts), String> {
    let mut opts = listen_opts(o);
    let addr = match address {
        Address::Any { port } if sock::has_ipv6() => {
            opts.v6only = Some(o.v6only);
            SocketAddr::from(([0u16; 8], *port))
        }
        Address::Any { port } => SocketAddr::from(([0u8; 4], *port)),
        Address::Ip(a) => *a,
        Address::Name { host, port } => return Err(format!("listen address must be an IP, not a name: {host}:{port}")),
        Address::Unix(p) => return Err(format!("unix-socket listeners are not supported yet: {}", p.display())),
    };
    Ok((addr, opts))
}

/// Why a listener could not be opened, with what to do about the usual reasons.
pub(crate) fn listen_error(addr: SocketAddr, e: &io::Error) -> String {
    let hint = match e.kind() {
        io::ErrorKind::PermissionDenied if addr.port() < 1024 => {
            " (ports below 1024 need root, or on Linux: setcap cap_net_bind_service=+ep uniproxy; or choose a port above 1023)"
        }
        io::ErrorKind::AddrInUse => " (another program, or another uniproxy, already listens there)",
        io::ErrorKind::AddrNotAvailable => " (this machine has no such address)",
        _ => "",
    };
    format!("cannot listen on {addr}: {e}{hint}")
}

/// Options of a listening socket, applied once by the master when it opens it.
fn listen_opts(o: &ListenOptions) -> ListenOpts {
    ListenOpts {
        backlog: o.backlog.map_or(1024, |b| b as i32),
        reuse_port: false,
        v6only: if o.v4v6 {
            Some(false)
        } else if o.v6only {
            Some(true)
        } else {
            None
        },
        defer_accept: o.defer_accept.then_some(1),
        tfo_queue: o.tfo.then_some(128),
        mss: o.mss,
        interface: o.interface.clone(),
        transparent: o.transparent,
    }
}

/// Options of every connection a listener accepts.
pub(crate) fn accepted_opts(o: &ListenOptions) -> StreamOpts {
    StreamOpts {
        keepalive: o.keepalive.as_ref().map(keepalive),
        nolinger: o.nolinger,
        user_timeout: o.tcp_user_timeout.map(|d| d.as_millis() as u32),
        source: None,
        tfo: false,
    }
}

/// Options of every connection a tcp listener makes to its servers.
pub(crate) fn server_opts(t: &TcpListener) -> StreamOpts {
    StreamOpts {
        keepalive: t.server_keepalive.as_ref().map(keepalive),
        nolinger: t.server_nolinger,
        user_timeout: None,
        source: t.source,
        tfo: t.server_tfo,
    }
}

/// The warning for a kernel limit below the accept queue we ask for: without it a burst of
/// connections is refused with no trace on our side.
fn backlog_note(config: &Config, kernel: Option<i32>) -> Option<String> {
    let l = &config.listen;
    let wanted = [&l.http_opts, &l.https_opts]
        .into_iter()
        .chain(config.tcp.iter().map(|t| &t.listen_opts))
        .map(|o| listen_opts(o).backlog)
        .max()?;
    let kernel = kernel.filter(|k| *k < wanted)?;
    let name = if cfg!(target_os = "linux") { "net.core.somaxconn" } else { "kern.ipc.somaxconn" };
    Some(format!(
        "the system caps the accept queue at {kernel} (asked for {wanted}): a burst of more new \
         connections than that is refused. Raise it with: sysctl -w {name}={wanted}"
    ))
}

/// Prints [`backlog_note`], if there is one.
pub(crate) fn note_backlog(config: &Config) {
    if let Some(note) = backlog_note(config, sock::max_backlog()) {
        note!("note: {note}");
    }
}

/// Asks the system to apply every connection option, once, to a throwaway socket.
pub(crate) fn check(config: &Config) -> Result<(), String> {
    let web = [
        ("listen.http", &config.listen.http_opts),
        ("listen.https", &config.listen.https_opts),
        ("listen.admin", &config.listen.admin_opts),
    ];
    for (name, o) in web {
        probe_accepted(&accepted_opts(o)).map_err(|e| format!("{name}: {e}"))?;
    }
    for (i, t) in config.tcp.iter().enumerate() {
        let n = i + 1;
        probe_accepted(&accepted_opts(&t.listen_opts)).map_err(|e| format!("tcp listener {n}: {e}"))?;
        // The probe binds `source` on port 0: it checks that the address is local, and does not
        // fail on a port an old worker still uses during a reload. The family follows `source`;
        // without it the probe uses IPv4 (the options do not depend on it).
        let mut probe = server_opts(t);
        let family = match probe.source {
            Some(src) => {
                probe.source = Some(SocketAddr::new(src.ip(), 0));
                src
            }
            None => SocketAddr::from(([0, 0, 0, 0], 0)),
        };
        sock::tcp_for_with(&family, &probe)
            .map(drop)
            .map_err(|e| format!("tcp listener {n}: server side: {e}"))?;
    }
    Ok(())
}

fn probe_accepted(opts: &StreamOpts) -> io::Result<()> {
    let s = sock::tcp_for(&SocketAddr::from(([127, 0, 0, 1], 0)))?;
    sock::apply_stream(&s, opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kernel_limit_below_the_backlog_is_reported() {
        let load = |listen: &str| {
            uniproxy_config::from_yaml(&format!("{listen}sites:\n  a.test:\n    to: [10.0.0.1:80]\n    tls: off\n"), "t.yaml").unwrap()
        };
        let c = load("");
        let note = backlog_note(&c, Some(128)).unwrap();
        assert!(note.contains("at 128 (asked for 1024)") && note.contains("somaxconn=1024"), "{note}");
        assert_eq!(backlog_note(&c, Some(1024)), None);
        assert_eq!(backlog_note(&c, None), None);
        let c = load("listen: { http: { address: \":80\", backlog: 8000 } }\n");
        assert!(backlog_note(&c, Some(4096)).unwrap().contains("asked for 8000"));
    }
}
