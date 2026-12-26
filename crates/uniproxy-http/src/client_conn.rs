//! Who is on the other side: what is known about a client connection and stays the same for
//! all its requests, and who a request is from when it came through a trusted proxy.

use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_config::model::Trusted;
use uniproxy_core::announce::Client;
use uniproxy_core::front_rules::Guest;
use uniproxy_core::greeting::{ClientTls, Ends, Unfinished};
use uniproxy_core::proxy_protocol::Tlvs;
use uniproxy_core::client_ctx::Wire;
use uniproxy_core::sessions::Session;
use uniproxy_h1::{Header, check_host};
use uniproxy_rules::ClientEdits;

use crate::ctx::ConnInfo;
use crate::frontend::FrontId;
use crate::stick::StickState;
use crate::txn::{SessionBox, SessionVars};

/// The HTTP that a connection speaks. (A request of HTTP/1 says itself whether it is 1.0 or 1.1.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Speaks {
    Http1,
    Http2,
    Http3,
}

impl Speaks {
    pub fn major(self) -> u8 {
        match self {
            Speaks::Http1 => 1,
            Speaks::Http2 => 2,
            Speaks::Http3 => 3,
        }
    }
}

/// A client connection, shared by its requests (`Rc`: they never leave the thread).
#[derive(Clone, Debug)]
pub(crate) struct ClientConn {
    /// The address that it has come to, which says what sites its requests may be for.
    pub front: FrontId,
    /// The client address: the other end of the connection, or the one that a PROXY header or
    /// a trusted proxy gave.
    pub peer: Addr,
    pub local: Option<Addr>,
    /// `None` on plain connections.
    pub tls: Option<Rc<ClientTls>>,
    pub speaks: Speaks,
    /// `proto h1` or `proto h2` of the listener: the only protocol it accepts (`None`: both).
    pub proto: Option<uniproxy_config::model::HttpProto>,
    /// The fields of the PROXY header, if one came first.
    pub announced: Option<Tlvs>,
    /// `idle_ping` of its listener.
    pub idle_ping: Option<Duration>,
    /// When it was accepted, and when its handshakes were over.
    pub accepted: Instant,
    pub ready: Instant,
    /// The request came through trusted proxies (`trusted_proxies`).
    pub via: Option<Via>,
    /// What the rules set for the whole connection.
    pub vars: SessionVars,
    /// What the rules have made it track in the stick tables, before its first request.
    pub stick: Option<Rc<StickState>>,
    /// Its place among the open connections (`show sess`).
    pub session: Session,
}

/// What trusted proxies say about a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Via {
    /// The client and the trusted proxies after it, for `X-Forwarded-For`: what stood before
    /// the client is only the client's word and is left out.
    pub chain: String,
    /// The client's side is HTTPS (`X-Forwarded-Proto`), when they say.
    pub https: Option<bool>,
    pub host: Option<Vec<u8>>,
}

/// Turns an IPv4-mapped IPv6 address (`::ffff:1.2.3.4`) into its IPv4 form so rate limits,
/// trusted-proxy checks, stick tables and logs see one address for a dual-stack client.
pub(crate) fn canonical(addr: Addr) -> Addr {
    match addr {
        Addr::Ip(SocketAddr::V6(v6)) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => Addr::Ip(SocketAddr::new(IpAddr::V4(v4), v6.port())),
            None => addr,
        },
        other => other,
    }
}

/// Canonicalizes both ends of a connection.
pub(crate) fn canonical_ends(ends: Ends) -> Ends {
    Ends { client: canonical(ends.client), local: ends.local.map(canonical) }
}

impl ClientConn {
    /// A plain HTTP/1 connection of a client that was let in.
    pub(crate) fn of(front: FrontId, guest: Guest, accepted: Instant, session: Session) -> ClientConn {
        // The `do-log` calls of connection rules of a site are not written (TCP listeners only).
        let Guest { ends, vars, stick, expects_proxy: _, asked: _ } = guest;
        ClientConn {
            vars: Rc::new(SessionBox { vars, spoe_done: None }.into()),
            stick,
            ..ClientConn::plain(front, ends, accepted, session)
        }
    }

    /// A plain HTTP/1 connection.
    pub(crate) fn plain(front: FrontId, ends: Ends, accepted: Instant, session: Session) -> ClientConn {
        let ends = canonical_ends(ends);
        ClientConn {
            front,
            peer: ends.client,
            local: ends.local,
            tls: None,
            speaks: Speaks::Http1,
            announced: None,
            proto: None,
            idle_ping: None,
            accepted,
            ready: accepted,
            via: None,
            vars: SessionVars::default(),
            stick: None,
            session,
        }
    }

    pub(crate) fn info(&self) -> ConnInfo<'_> {
        ConnInfo {
            peer: self.peer,
            local: self.local,
            tls: self.tls.as_deref(),
            announced: self.announced.as_ref(),
            session: &self.session,
        }
    }

    /// Its handshake, if that is not over yet.
    pub(crate) fn pending(&self) -> Option<&Rc<dyn Unfinished>> {
        self.tls.as_ref()?.pending()
    }

    /// How a server is told of it (`send_proxy`).
    pub(crate) fn as_client(&self) -> Option<Client<'_>> {
        let alpn = self.tls.as_ref().and_then(|t| t.alpn.as_deref());
        Some(Client { src: self.peer, dst: self.local?, alpn })
    }

    /// Does what the rules on a request want done to its client, and gives the client as the rest of
    /// the request is to see it (`set-src`, `set-dst`), if that is another now.
    pub(crate) fn after(&self, by: &ClientEdits) -> Option<Rc<ClientConn>> {
        Wire::Session(&self.session).follow(by);
        self.moved(by)
    }

    /// The client that the rules have made of this one, if it is another.
    pub(crate) fn moved(&self, by: &ClientEdits) -> Option<Rc<ClientConn>> {
        if !by.src.is_moved() && !by.dst.is_moved() {
            return None;
        }
        let mut ends = Ends { client: self.peer, local: self.local };
        ends.moved(by);
        let ends = canonical_ends(ends);
        let mut conn = ClientConn { peer: ends.client, local: ends.local, ..self.clone() };
        // What trusted proxies say about the client is not about this one.
        if let (Some(via), Some(ip)) = (&mut conn.via, ends.client.ip())
            && self.peer.ip() != Some(ip)
        {
            via.chain = ip.to_string();
        }
        Some(Rc::new(conn))
    }

    /// Whether the client itself speaks HTTPS, here or to the trusted proxy before us.
    pub(crate) fn https(&self) -> bool {
        self.via.as_ref().and_then(|v| v.https).unwrap_or(self.tls.is_some())
    }

    /// Who the request with these headers is from: the connection as it is, or the client named
    /// by the `trusted` proxy at its other end.
    pub(crate) fn of_request(self: &Rc<Self>, headers: &[Header<'_>], trusted: &Trusted) -> Rc<ClientConn> {
        if !trusted.has(self.peer) {
            return self.clone();
        }
        let proxy = self.peer.ip();
        // Every proxy appends the address it got the request from: from the right, the hops are
        // vouched for up to the first one that is not a trusted proxy. That is the client.
        let hops = || values(headers, b"x-forwarded-for").flat_map(|v| v.split(|&b| b == b',')).map(hop);
        let mut client = None;
        let mut chain: Vec<String> = Vec::new();
        for ip in hops().collect::<Vec<_>>().into_iter().rev() {
            let Some(ip) = ip else { break }; // not an address: nothing before it can be trusted
            client = Some(ip);
            chain.insert(0, ip.to_string());
            if !trusted.has_ip(ip) {
                break;
            }
        }
        chain.extend(proxy.map(|ip| ip.to_string()));
        // Of a list what the proxy next to us has written, which is the last.
        let last = |name: &'static [u8]| values(headers, name).last()?.rsplit(|b| *b == b',').next().map(<[u8]>::trim_ascii);
        let https = last(b"x-forwarded-proto").and_then(|v| match () {
            _ if v.eq_ignore_ascii_case(b"https") => Some(true),
            _ if v.eq_ignore_ascii_case(b"http") => Some(false),
            _ => None,
        });
        let via = Via { chain: chain.join(", "), https, host: last(b"x-forwarded-host").filter(|h| check_host(h).is_ok()).map(<[u8]>::to_vec) };
        let peer = match client {
            Some(ip) if client != proxy => Addr::Ip(SocketAddr::new(ip, 0)),
            _ => self.peer,
        };
        Rc::new(ClientConn { peer, via: Some(via), ..ClientConn::clone(self) })
    }
}

fn values<'a>(headers: &'a [Header<'a>], name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value)
}

/// One `X-Forwarded-For` entry: an address, which some proxies write with a port.
fn hop(entry: &[u8]) -> Option<IpAddr> {
    let s = std::str::from_utf8(entry.trim_ascii()).ok()?;
    let ip = s.parse().ok().or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()));
    ip.or_else(|| s.strip_prefix('[')?.strip_suffix(']')?.parse().ok()).map(|ip: IpAddr| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use uniproxy_config::model::IpNet;

    use super::*;

    fn through(peer: &str, trusted: &[(&str, u8)], headers: &[(&str, &str)]) -> Rc<ClientConn> {
        let nets = trusted.iter().map(|(a, p)| IpNet::new(a.parse().unwrap(), *p).unwrap()).collect();
        let hs: Vec<Header<'_>> = headers.iter().map(|(n, v)| Header { name: n.as_bytes(), value: v.as_bytes() }).collect();
        let ends = Ends { client: peer.parse().unwrap(), local: None };
        Rc::new(ClientConn::plain(FrontId::HTTP, ends, Instant::now(), Session::unlisted(ends.client))).of_request(&hs, &Trusted { nets, unix: true })
    }

    const TEN: &[(&str, u8)] = &[("10.0.0.0", 8)];

    #[test]
    fn a_stranger_is_not_believed() {
        let c = through("198.51.100.9:4000", TEN, &[("X-Forwarded-For", "6.6.6.6"), ("X-Forwarded-Proto", "https")]);
        assert_eq!(c.peer, "198.51.100.9:4000".parse().unwrap());
        assert!(c.via.is_none() && !c.https());
    }

    #[test]
    fn the_client_is_the_first_hop_from_the_right_that_is_no_proxy() {
        // The client claimed to be 6.6.6.6 before it reached the first proxy.
        let xff = [("x-forwarded-for", "6.6.6.6, 203.0.113.5"), ("X-Forwarded-For", "10.0.0.2"), ("x-forwarded-proto", "https")];
        let c = through("10.0.0.1:4000", TEN, &xff);
        assert_eq!(c.peer.ip(), "203.0.113.5".parse().ok());
        assert_eq!(c.via.as_ref().unwrap().chain, "203.0.113.5, 10.0.0.2, 10.0.0.1");
        assert!(c.https());
    }

    #[test]
    fn a_proxy_behind_a_unix_socket_names_the_client() {
        let c = through("unix:/run/u.sock", TEN, &[("x-forwarded-for", "6.6.6.6, 203.0.113.5, 10.0.0.2")]);
        assert_eq!((c.peer.ip(), c.via.as_ref().unwrap().chain.as_str()), ("203.0.113.5".parse().ok(), "203.0.113.5, 10.0.0.2"));
        let c = through("unix:/run/u.sock", TEN, &[]);
        assert_eq!((c.peer.ip(), c.via.as_ref().unwrap().chain.as_str()), (None, ""));
    }

    #[test]
    fn garbage_ends_the_chain_and_no_header_means_the_proxy_itself() {
        let c = through("10.0.0.1:4000", TEN, &[("x-forwarded-for", "203.0.113.5, unknown, 10.0.0.3")]);
        assert_eq!(c.peer.ip(), "10.0.0.3".parse().ok());
        assert_eq!(c.via.as_ref().unwrap().chain, "10.0.0.3, 10.0.0.1");
        let c = through("10.0.0.1:4000", TEN, &[]);
        assert_eq!(c.peer, "10.0.0.1:4000".parse().unwrap());
        assert_eq!(c.via.as_ref().unwrap().chain, "10.0.0.1");
    }

    #[test]
    fn of_the_scheme_and_the_host_the_last_word_counts_if_it_is_one() {
        let via = |headers: &[(&str, &str)]| through("10.0.0.1:4000", TEN, headers).via.clone().unwrap();
        assert_eq!(via(&[("x-forwarded-proto", "http, https")]).https, Some(true));
        assert_eq!(via(&[("x-forwarded-proto", "https"), ("x-forwarded-proto", "https,http")]).https, Some(false));
        assert_eq!(via(&[("x-forwarded-host", "evil.test, a.test:8443")]).host.as_deref(), Some(&b"a.test:8443"[..]));
        for bad in ["a.test/x", "a b", "u@a.test", "a.test:x"] {
            assert_eq!(via(&[("x-forwarded-host", bad)]).host, None, "{bad}");
        }
    }

    #[test]
    fn addresses_come_with_ports_brackets_and_mapped() {
        for (entry, ip) in [
            ("203.0.113.5:1234", "203.0.113.5"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("::ffff:203.0.113.5", "203.0.113.5"),
        ] {
            assert_eq!(through("[::ffff:10.0.0.1]:1", TEN, &[("x-forwarded-for", entry)]).peer.ip(), ip.parse().ok(), "{entry}");
        }
    }

    #[test]
    fn ipv4_mapped_peer_and_local_addresses_are_canonicalized_on_entry() {
        let mapped: Addr = "[::ffff:203.0.113.5]:4000".parse().unwrap();
        let local: Addr = "[::ffff:10.0.0.1]:443".parse().unwrap();
        let conn = ClientConn::plain(FrontId::HTTP, Ends { client: mapped, local: Some(local) }, Instant::now(), Session::unlisted(mapped));
        assert_eq!(conn.peer, "203.0.113.5:4000".parse().unwrap());
        assert_eq!(conn.local, Some("10.0.0.1:443".parse().unwrap()));

        let proxied = through("[::ffff:10.0.0.1]:1", TEN, &[]);
        assert_eq!(proxied.peer, "10.0.0.1:1".parse().unwrap());
        assert_eq!(proxied.via.as_ref().unwrap().chain, "10.0.0.1");

        let moved = canonical_ends(Ends { client: "[::ffff:198.51.100.7]:999".parse().unwrap(), local: None });
        assert_eq!(moved.client, "198.51.100.7:999".parse().unwrap());
    }
}
