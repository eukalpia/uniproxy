//! Socket options from the configuration: the listener options the master sets when it opens
//! a socket, the connection options of accepted sockets, and the options of connections to
//! servers. [`check`] asks the system about all of them at load, so an option it refuses fails
//! the configuration with its name instead of failing later, per connection.

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;

use uniproxy_addr::{Addr, UnixAddr};
use uniproxy_config::Config;
use uniproxy_config::model::{Action, Address, ListenOptions, SaveSyn, ServerSocket, Transparent};
use uniproxy_core::lb::ServerSpec;
use uniproxy_core::way::{self, keepalive};
use uniproxy_io::connect::{self, ConnectOpts};
use uniproxy_io::Md5Key;
use uniproxy_io::privs::{self, Rights};
use uniproxy_io::sock::{self, ListenOpts, StreamOpts, SynFrom};
use uniproxy_io::sockbuf::Buffers;
use uniproxy_io::unix::Access;
use uniproxy_rt::note;

/// The address and socket options of a listener. `:80` means every address of the machine, IPv6
/// and IPv4 in one socket (IPv4 only where the system has no IPv6).
pub(crate) fn listener(address: &Address, o: &ListenOptions) -> Result<(Addr, ListenOpts), String> {
    let mut opts = listen_opts(o);
    let addr = match address {
        Address::Any { port } if sock::has_ipv6() => {
            opts.v6only = Some(o.v6only);
            Addr::Ip(([0u16; 8], *port).into())
        }
        Address::Any { port } => Addr::Ip(([0u8; 4], *port).into()),
        Address::Ip(a) => Addr::Ip(*a),
        Address::Name { host, port } => return Err(format!("listen address must be an IP, not a name: {host}:{port}")),
        Address::Unix(a) => {
            opts.access = access(o).map_err(|e| format!("cannot listen on {a}: {e}"))?;
            Addr::Unix(known_here(*a)?)
        }
    };
    Ok((addr, opts))
}

/// `a`, unless it is a socket without a file and this system has no such thing.
pub(crate) fn known_here(a: UnixAddr) -> Result<UnixAddr, String> {
    match a.path() {
        None if !cfg!(target_os = "linux") => Err(format!("{a}: only Linux has unix sockets without a file, use unix:/path")),
        _ => Ok(a),
    }
}

fn access(o: &ListenOptions) -> io::Result<Access> {
    let of_us = Access::default();
    Ok(Access {
        mode: o.mode.unwrap_or(of_us.mode),
        uid: o.user.as_deref().map(privs::lookup_user).transpose()?.map(|a| a.uid),
        gid: o.group.as_deref().map(privs::lookup_group).transpose()?,
    })
}

/// Why a listener could not be opened, with what to do about the usual reasons.
pub(crate) fn listen_error(addr: Addr, e: &io::Error) -> String {
    let hint = match e.kind() {
        io::ErrorKind::PermissionDenied if addr.port().is_some_and(|p| p < 1024) => {
            " (ports below 1024 need root, or on Linux: setcap cap_net_bind_service=+ep uniproxy; or choose a port above 1023)"
        }
        io::ErrorKind::PermissionDenied if addr.unix().is_some() => {
            " (it takes the right to write in the directory, and root to give the socket to another user)"
        }
        io::ErrorKind::NotFound if addr.unix().is_some() => " (there is no such directory)",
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
        namespace: o.namespace.clone(),
        transparent: o.transparent,
        // (The master sets it for the addresses of `vrrp`.)
        freebind: false,
        save_syn: o.save_syn.map(|from| match from {
            SaveSyn::Ip => SynFrom::Ip,
            SaveSyn::Ethernet => SynFrom::Ethernet,
        }),
        congestion: o.congestion_control.clone(),
        // (Its length has been checked with the configuration.)
        md5: o.tcp_md5.as_ref().and_then(|password| Md5Key::new(&password.0)),
        access: Access::default(),
    }
}

/// Options of every connection a listener accepts.
pub(crate) fn accepted_opts(o: &ListenOptions) -> StreamOpts {
    StreamOpts {
        keepalive: o.keepalive.as_ref().map(keepalive),
        nolinger: o.nolinger,
        user_timeout: o.tcp_user_timeout.map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
    }
}

/// The warning for a kernel limit below the accept queue we ask for: without it a burst of
/// connections is refused with no trace on our side.
fn backlog_note(config: &Config, kernel: Option<i32>) -> Option<String> {
    let l = &config.listen;
    let wanted = [&l.http_opts, &l.https_opts]
        .into_iter()
        .chain(l.more.iter().map(|m| &m.opts))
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

/// `limits.sockets`: of accepted connections, and of connections to servers.
pub(crate) fn buffers(config: &Config) -> [Buffers; 2] {
    let s = &config.limits.sockets;
    [&s.client, &s.server].map(|s| Buffers { rcvbuf: s.rcvbuf, sndbuf: s.sndbuf, notsent_lowat: s.notsent_lowat })
}

/// Asks the system to apply every connection option, once, to a throwaway socket.
pub(crate) fn check(config: &Config) -> Result<(), String> {
    for (side, b) in ["client", "server"].into_iter().zip(buffers(config)) {
        b.check().map_err(|e| format!("limits.sockets.{side}: {e}"))?;
    }
    let l = &config.listen;
    let web = [("listen.http", &l.http, &l.http_opts), ("listen.https", &l.https, &l.https_opts), ("listen.admin", &l.admin, &l.admin_opts)];
    let web = web.into_iter().map(|(name, address, o)| (name.to_owned(), address.as_ref(), o));
    for (name, address, o) in web.chain(l.more.iter().map(|m| (format!("listen.more.{}", m.name), Some(&m.address), &m.opts))) {
        for address in address.into_iter().flat_map(|first| o.all(first)) {
            listener(address, o).map_err(|e| format!("{name}: {e}"))?;
        }
        probe_accepted(&accepted_opts(o)).map_err(|e| format!("{name}: {e}"))?;
    }
    for (i, s) in l.command_sockets.iter().enumerate() {
        listener(&s.address, &s.opts).map_err(|e| format!("listen.command_sockets {}: {e}", i + 1))?;
        probe_accepted(&accepted_opts(&s.opts)).map_err(|e| format!("listen.command_sockets {}: {e}", i + 1))?;
    }
    if let Some(h) = &l.http3 {
        crate::http3::place(h).map_err(|e| format!("listen.http3: {e}"))?;
    }
    for (i, t) in config.tcp.iter().enumerate() {
        let n = i + 1;
        listener(&t.listen, &t.listen_opts).map_err(|e| format!("tcp listener {n}: {e}"))?;
        probe_accepted(&accepted_opts(&t.listen_opts)).map_err(|e| format!("tcp listener {n}: {e}"))?;
    }
    for (i, u) in config.udp.iter().enumerate() {
        crate::udp_listeners::place(u).map_err(|e| format!("udp listener {}: {e}", i + 1))?;
    }
    check_servers(config, false)
}

/// The settings of the connections to every server that has some, and whose they are.
fn to_servers(config: &Config) -> impl Iterator<Item = (String, &ServerSocket)> {
    let of_sites = config.sites.iter().flat_map(|site| {
        let proxies = site.routes.iter().filter_map(|r| match &r.action {
            Action::Proxy(p) => Some(p),
            _ => None,
        });
        proxies.map(move |p| (site.key().into_owned(), &p.server_socket, &p.backends))
    });
    let of_listeners = config.streams().enumerate().flat_map(|(i, t)| {
        let whose = i.checked_sub(config.tcp.len()).map_or_else(|| format!("tcp listener {}", i + 1), |i| format!("udp listener {}", i + 1));
        t.pools().map(move |pool| (whose.clone(), &pool.server_socket, &pool.backends))
    });
    of_sites.chain(of_listeners).flat_map(|(whose, route, servers)| {
        servers.iter().map(move |b| b.socket_as(route)).filter(|s| **s != ServerSocket::default()).map(move |s| (whose.clone(), s))
    })
}

/// The rights of root that a process needs which makes these connections. `marks`: and which marks packets.
pub(crate) fn rights(config: &Config, marks: bool) -> Rights {
    let mut need = Rights { net_admin: marks, ..Rights::default() };
    for (_, s) in to_servers(config) {
        let ports = s.source.map(|s| s.ports.map_or(s.addr.port(), |(first, _)| first));
        // (A client may come from such a port itself.)
        need.net_bind_service |= matches!(ports, Some(1..1024)) || s.transparent == Some(Transparent::Client);
        need.net_raw |= s.transparent.is_some() || s.interface.is_some();
        need.net_admin |= s.congestion_control.as_deref().is_some_and(|name| !is_for_all(name));
    }
    need
}

/// Goes into the network namespaces that connections to servers go out of, while this process has the right to.
pub(crate) fn enter_namespaces(config: &Config) -> Result<(), String> {
    to_servers(config).filter_map(|(whose, s)| Some((whose, s.namespace.as_deref()?))).try_for_each(|(whose, name)| {
        uniproxy_io::netns::enter(name).map_err(|e| format!("{whose}: server_socket: {e}"))
    })
}

/// Whether every process may choose this congestion control (Linux: some are for root).
fn is_for_all(congestion: &str) -> bool {
    let known = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_allowed_congestion_control");
    known.map_or(true, |names| names.split_whitespace().any(|name| name == congestion))
}

/// Whether the system connects to the servers as the configuration says. `now`: and this process
/// may; without it, that is not asked, since another process may have more rights.
pub(crate) fn check_servers(config: &Config, now: bool) -> Result<(), String> {
    let mut known = HashSet::new();
    let refused = |e: &io::Error| now || e.kind() != io::ErrorKind::PermissionDenied;
    for (whose, s) in to_servers(config) {
        if let Some(way) = way::options(s)
            && known.insert(way.clone())
            && let Err(e) = probe_connect(&way.socket)
            && refused(&e)
        {
            return Err(format!("{whose}: server_socket: {e}"));
        }
        if s.transparent.is_some()
            && let Err(e) = connect::may_be_foreign()
            && refused(&e)
        {
            return Err(format!("{whose}: {}", not_foreign(&e)));
        }
    }
    Ok(())
}

/// The same for a server that is added while the proxy runs.
pub(crate) fn check_newcomer(spec: &ServerSpec) -> Result<(), String> {
    if let Some(way) = &spec.way {
        probe_connect(&way.socket).map_err(|e| e.to_string())?;
    }
    if spec.send_proxy.is_masked() {
        connect::may_be_foreign().map_err(|e| not_foreign(&e))?;
    }
    Ok(())
}

fn not_foreign(e: &io::Error) -> String {
    let hint = if e.kind() == io::ErrorKind::PermissionDenied { ": it needs CAP_NET_RAW" } else { "" };
    format!("server_socket.transparent: this process may not connect from the address of somebody else ({e}){hint}")
}

/// Opens a socket as for a connection and leaves it at that. It tells whether `source` is an address
/// of this machine; the port may be one that a worker before this one still uses.
fn probe_connect(opts: &ConnectOpts) -> io::Result<()> {
    let mut opts = opts.clone();
    let mut to = SocketAddr::from(([127, 0, 0, 1], 0));
    if let Some(source) = &mut opts.source {
        source.addr.set_port(0);
        to = source.addr;
    }
    connect::socket_for(to.into(), &opts).map(drop)
}

fn probe_accepted(opts: &StreamOpts) -> io::Result<()> {
    let s = sock::tcp_for(&SocketAddr::from(([127, 0, 0, 1], 0)))?;
    sock::prepare_accepted(&s, opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_setting_that_the_system_refuses_fails_the_check() {
        let load = |sockets: &str| {
            let text = format!("limits: {{sockets: {sockets}}}\nsites:\n  a.test:\n    to: [10.0.0.1:80]\n    tls: off\n");
            check(&uniproxy_config::from_yaml(&text, "t.yaml").unwrap())
        };
        assert_eq!(load("{server: {rcvbuf: 64k, sndbuf: 64k}}"), Ok(()));
        let lowat = load("{server: {notsent_lowat: 16k}}");
        match cfg!(target_os = "linux") {
            true => assert_eq!(lowat, Ok(())),
            false => assert!(lowat.unwrap_err().starts_with("limits.sockets.server: "), ""),
        }
    }

    #[test]
    fn the_rights_are_those_of_every_pool_and_of_the_rules_together() {
        let of = |route: &str, marks: bool| {
            let text = format!(
                "tcp:\n  - listen: \":25\"\n    to: \"10.0.0.1:25\"\n    routes:\n      - {{ if: \"{{ src 10.0.0.0/8 }}\", name: near, to: \"10.0.0.2:25\", server_socket: {route} }}\n"
            );
            rights(&uniproxy_config::from_yaml(&text, "t.yaml").unwrap_or_else(|e| panic!("{e:?}")), marks)
        };
        assert_eq!(of("{ tfo: true }", false), Rights::default());
        assert_eq!(of("{ interface: eth1 }", true), Rights { net_raw: true, net_admin: true, ..Rights::default() });
        assert_eq!(of("{ source: \"10.0.0.9:1000\" }", false), Rights { net_bind_service: true, ..Rights::default() });
        // (Only Linux says which are for everybody.)
        assert_eq!(of("{ congestion_control: no-such }", false).net_admin, cfg!(target_os = "linux"));
    }

    #[test]
    fn a_very_long_timeout_is_not_a_short_one() {
        let of = |days: u64| accepted_opts(&ListenOptions { tcp_user_timeout: Some(std::time::Duration::from_secs(days * 86400)), ..ListenOptions::default() }).user_timeout;
        assert_eq!([of(1), of(49), of(50), of(100)], [Some(86_400_000), Some(4_233_600_000), Some(u32::MAX), Some(u32::MAX)]);
    }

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
