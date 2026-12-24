//! The way to a server (`server_socket`): where the connections to it come from, and the options
//! of their sockets.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_config::model::{ServerSocket, TcpKeepAlive, Transparent};
use uniproxy_rt::{ConnectOpts, KeepAlive, Md5Key, Source, StreamOpts};
use uniproxy_rules::{LogFmt, Packets};
use uniproxy_rules::logfmt::RuleInfo;

use crate::announce::{Announce, Client};

/// The seconds of a keep-alive setting (the configuration has at least one everywhere).
pub fn keepalive(k: &TcpKeepAlive) -> KeepAlive {
    KeepAlive {
        idle: k.idle.map(|d| d.as_secs() as u32),
        interval: k.interval.map(|d| d.as_secs() as u32),
        count: k.count,
    }
}

/// What the configuration says of the connections to a server, as far as it is the same for all of
/// them. `None`: nothing.
pub fn options(s: &ServerSocket) -> Option<Arc<ConnectOpts>> {
    let opts = ConnectOpts {
        stream: StreamOpts {
            keepalive: s.keepalive.as_ref().map(keepalive),
            nolinger: s.nolinger,
            user_timeout: s.tcp_user_timeout.map(|d| d.as_millis().min(u128::from(u32::MAX)) as u32),
        },
        source: s.source.map(|s| Source { ports: s.ports, ..s.addr.into() }),
        interface: s.interface.as_deref().map(Into::into),
        tfo: s.tfo,
        congestion: s.congestion_control.as_deref().map(Into::into),
        // (Its length has been checked with the configuration.)
        md5: s.tcp_md5.as_ref().and_then(|password| Md5Key::new(&password.0)),
        // Rules decide on these, for one request or client.
        mark: None,
        tos: None,
    };
    (opts != ConnectOpts::default()).then(|| Arc::new(opts))
}

/// Whose address the server sees instead of ours (`transparent`).
pub(crate) enum Mask {
    Client { port: bool },
    Address(SocketAddr),
    Format(LogFmt),
}

impl Mask {
    pub fn compile(t: &Transparent, acls: &AclSet) -> Result<Mask, String> {
        Ok(match t {
            Transparent::Client => Mask::Client { port: true },
            Transparent::ClientIp => Mask::Client { port: false },
            Transparent::Address(addr) => Mask::Address(*addr),
            Transparent::Format(text) => {
                Mask::Format(LogFmt::compile(text, acls, false).map_err(|e| format!("server_socket.transparent {text}: {}", e.message))?)
            }
        })
    }

    /// Whether it needs to know more than the addresses of the client.
    pub fn asks(&self) -> bool {
        matches!(self, Mask::Format(_))
    }

    /// The address for a connection on behalf of `client`, of which `known` is known.
    pub fn of(&self, client: Option<Client<'_>>, known: Option<&dyn Ctx>) -> Origin {
        let addr = match self {
            Mask::Address(addr) => Some(*addr),
            Mask::Client { port } => client.and_then(|c| c.src.inet()).map(|a| if *port { a } else { SocketAddr::new(a.ip(), 0) }),
            Mask::Format(fmt) => known.and_then(|known| {
                let mut text = Vec::new();
                fmt.render_raw(known, &RuleInfo(known), &mut Scratch::default(), &mut text);
                let text = str::from_utf8(&text).ok()?.trim();
                text.parse().ok().or_else(|| Some(SocketAddr::new(text.parse::<IpAddr>().ok()?, 0)))
            }),
        };
        let addr = addr.map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()));
        addr.filter(|a| is_somebodys(a.ip())).map_or(Origin::Nowhere, Origin::At)
    }
}

/// Whether one machine can have this address. With the others `bind` works, and then the system
/// takes an address of ours.
fn is_somebodys(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// Where a connection that one client is the reason for comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Origin {
    At(SocketAddr),
    /// The client has no address, or the format gives none. Such a connection is not made: from our
    /// own address the server would take the client for one of its own network.
    Nowhere,
}

/// What a connection is opened with to a server that is reached as `own` says, for those who are
/// `announced` to it. `begins`: this side has something to say at once.
pub(crate) fn opts_for<'a>(own: Option<&'a ConnectOpts>, announced: Option<&Announce>, begins: bool) -> io::Result<Cow<'a, ConnectOpts>> {
    let mut opts = opts_from(own, announced.and_then(Announce::origin), begins)?;
    let packets = announced.map(Announce::packets).unwrap_or_default();
    if packets != Packets::default() {
        let opts = opts.to_mut();
        (opts.mark, opts.tos) = (packets.mark, packets.tos);
    }
    Ok(opts)
}

/// Of these, those that come `from` an address of their own (`None`: as `own` says).
fn opts_from(own: Option<&ConnectOpts>, origin: Option<Origin>, begins: bool) -> io::Result<Cow<'_, ConnectOpts>> {
    let mut opts = own.map_or_else(|| Cow::Owned(ConnectOpts::default()), Cow::Borrowed);
    match origin {
        None => {}
        Some(Origin::Nowhere) => {
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "server_socket.transparent: this client has no address to come from"));
        }
        Some(Origin::At(addr)) => {
            let ports = opts.source.and_then(|s| s.ports).filter(|_| addr.port() == 0);
            opts.to_mut().source = Some(Source { addr, ports, foreign: true });
        }
    }
    if opts.tfo && !begins {
        // The system would wait for our first bytes, and we for those of the server.
        opts.to_mut().tfo = false;
    }
    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(addr: &str) -> SocketAddr {
        addr.parse().unwrap()
    }

    /// Otherwise a server that speaks first and this side would wait for each other.
    #[test]
    fn fast_open_is_for_who_begins_to_speak() {
        let own = ConnectOpts { tfo: true, ..ConnectOpts::default() };
        assert_eq!([true, false].map(|begins| opts_from(Some(&own), None, begins).unwrap().tfo), [true, false]);
    }

    /// Whoever could name one of the others would be taken for this machine.
    #[test]
    fn only_the_address_of_one_machine_is_an_origin() {
        let of = |addr| Mask::Address(at(addr)).of(None, None);
        for ours in ["0.0.0.0:0", "0.0.0.0:80", "255.255.255.255:0", "224.0.0.1:0", "[::]:0", "[ff02::1]:0", "[::ffff:0.0.0.0]:0"] {
            assert_eq!(of(ours), Origin::Nowhere, "{ours}");
        }
        assert_eq!(of("[::ffff:192.0.2.7]:5"), Origin::At(at("192.0.2.7:5")));
        assert_eq!(of("[2001:db8::7]:0"), Origin::At(at("[2001:db8::7]:0")));
    }

    #[test]
    fn the_rules_decide_on_the_packets_and_on_nothing_else() {
        let own = ConnectOpts { interface: Some("eth1".into()), ..ConnectOpts::default() };
        let packets = Packets { mark: Some(7), tos: None };
        let opts = opts_for(Some(&own), Announce::marked(None, packets).as_ref(), true).unwrap();
        assert_eq!(*opts, ConnectOpts { mark: Some(7), ..own.clone() });
        assert_eq!(Announce::marked(None, Packets::default()), None);
        assert!(matches!(opts_for(Some(&own), None, true), Ok(Cow::Borrowed(_))));
    }

    /// The ports of the source are for clients whose own ports do not matter.
    #[test]
    fn the_client_goes_before_the_source() {
        let source = Source { ports: Some((1000, 2000)), ..at("10.0.0.5:0").into() };
        let own = ConnectOpts { source: Some(source), interface: Some("eth1".into()), ..ConnectOpts::default() };
        let from = |origin| opts_from(Some(&own), Some(origin), true).map(|o| (o.source.unwrap(), o.interface.clone()));
        let (ip, port) = (at("192.0.2.7:0"), at("192.0.2.7:99"));
        assert_eq!(from(Origin::At(ip)).unwrap(), (Source { addr: ip, ports: source.ports, foreign: true }, own.interface.clone()));
        assert_eq!(from(Origin::At(port)).unwrap().0, Source { addr: port, ports: None, foreign: true });
        assert_eq!(from(Origin::Nowhere).unwrap_err().kind(), io::ErrorKind::AddrNotAvailable);
        assert_eq!(opts_from(None, None, true).unwrap().as_ref(), &ConnectOpts::default());
    }
}
