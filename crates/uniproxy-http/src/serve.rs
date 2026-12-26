//! Accepting clients: the listeners' accept loops, connection limits, the TLS configuration
//! per site, and the PROXY protocol header.

use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_core::client_ctx::Wire;
use uniproxy_core::front_rules::Guest;
use uniproxy_core::greeting::{ClientTls, Ends, Greeting, handshake_error, read_greeting};
use uniproxy_config::model::AcceptProxy;
use uniproxy_core::proxy_protocol::Tlvs;
use uniproxy_core::sessions::{Door, Session};
use uniproxy_core::sockets::Socket;
use uniproxy_core::tcp::Passed;
use uniproxy_rt::{self as rt, LocalAccept};

use crate::client_conn::{ClientConn, Speaks, canonical_ends};
use crate::frontend::FrontId;
use crate::h1::serve_connection;
use crate::service::Worker;

/// Accept loop for one plain-HTTP listener on the current thread.
pub async fn serve_http(accept: LocalAccept, worker: Rc<Worker>) {
    serve_http_with(accept, worker, Entrance::default()).await
}

/// What a listener has of its own, besides its limits.
#[derive(Debug, Clone, Default)]
pub struct Entrance {
    /// Every client sends a PROXY protocol header first (`proxy_protocol`).
    pub proxy_protocol: AcceptProxy,
    /// A client of HTTP/2 that has said nothing for so long is asked whether it is still there.
    pub idle_ping: Option<Duration>,
    /// `proto` of the listener: `h1` refuses the HTTP/2 preface, `h2` refuses HTTP/1.1.
    pub proto: Option<uniproxy_config::model::HttpProto>,
    /// Its address, if that is counted by itself (`socket_stats`).
    pub socket: Option<std::sync::Arc<Socket>>,
}

/// [`serve_http`]; with `proxy_protocol` every client sends a PROXY protocol header first
/// (`listen.http.proxy_protocol: accept`), and its source address is the client address
/// that rules and logs see. Clients without a valid header are closed.
pub async fn serve_http_with(accept: LocalAccept, worker: Rc<Worker>, own: Entrance) {
    serve_plain(FrontId::HTTP, accept, worker, own).await
}

/// Accept loop for an address of `listen.more`, with the TLS configurations that it has if its clients
/// speak TLS.
pub async fn serve_more(front: FrontId, accept: LocalAccept, worker: Rc<Worker>, tls: Option<std::sync::Arc<TlsConfigs>>, own: Entrance) {
    match tls {
        Some(tls) => serve_tls(front, accept, worker, tls, own).await,
        None => serve_plain(front, accept, worker, own).await,
    }
}

async fn serve_plain(front: FrontId, accept: LocalAccept, worker: Rc<Worker>, own: Entrance) {
    let _alive = rt::AcceptLoop::enter();
    let door = Door::at(worker.svc.gate(front), own.socket.clone());
    let (has_header, idle_ping, proto) = (own.proxy_protocol.is_on(), own.idle_ping, own.proto);
    while let Some((client, peer)) = accept.accept_until_shutdown().await {
        let ends = canonical_ends(Ends { client: peer, local: client.bound_to() });
        let (place, guest) = match worker.admit(front, Wire::New(&client), ends, &own.proxy_protocol).await {
            Ok(admitted) => admitted,
            Err(how) => {
                client.handle().part(how);
                continue;
            }
        };
        let (since, session) = (rt::now(), Session::begin(&door, &client, guest.ends.client));
        let w = worker.clone();
        rt::spawn(async move {
            let _place = place;
            let Some(met) = meet(&client, None, guest, has_header, front, &w).await else { return };
            Newcomer { front, met, since, session, idle_ping, proto }.talk(client, &w).await
        });
    }
}

/// Accept loop for one HTTPS listener: TLS handshake (bounded by the handshake timeout),
/// then the same request loop as plain HTTP, with `X-Forwarded-Proto: https` and the
/// SNI/Host consistency check.
pub async fn serve_https(accept: LocalAccept, worker: Rc<Worker>, tls: std::sync::Arc<TlsConfigs>) {
    serve_https_with(accept, worker, tls, Entrance::default()).await
}

/// [`serve_https`] with the PROXY protocol header option of [`serve_http_with`].
pub async fn serve_https_with(
    accept: LocalAccept,
    worker: Rc<Worker>,
    tls: std::sync::Arc<TlsConfigs>,
    own: Entrance,
) {
    serve_tls(FrontId::HTTPS, accept, worker, tls, own).await
}

async fn serve_tls(front: FrontId, accept: LocalAccept, worker: Rc<Worker>, tls: std::sync::Arc<TlsConfigs>, own: Entrance) {
    let _alive = rt::AcceptLoop::enter();
    let door = Door::at(worker.svc.gate(front), own.socket.clone());
    let (has_header, idle_ping, proto) = (own.proxy_protocol.is_on(), own.idle_ping, own.proto);
    while let Some((tcp, peer)) = accept.accept_until_shutdown().await {
        let ends = canonical_ends(Ends { client: peer, local: tcp.bound_to() });
        let (place, guest) = match worker.admit(front, Wire::New(&tcp), ends, &own.proxy_protocol).await {
            Ok(admitted) => admitted,
            Err(how) => {
                tcp.handle().part(how);
                continue;
            }
        };
        let (since, session) = (rt::now(), Session::begin(&door, &tcp, guest.ends.client));
        let (w, tls) = (worker.clone(), tls.clone());
        rt::spawn(async move {
            let _place = place;
            let Some(met) = meet(&tcp, None, guest, has_header, front, &w).await else { return };
            Newcomer { front, met, since, session, idle_ping, proto }.shake_hands(tcp, &tls, w).await
        });
    }
}

/// Takes over a client that a TCP listener gives on (`pass`), as if it had come to this address: its limits
/// and its rules are for it as well, and who comes to it with a PROXY header has to send one here, if that
/// listener has not read it. Until there is a place here the client keeps the one that it has there. False: this address
/// takes nobody any more.
pub async fn take_over(front: FrontId, passed: Passed, worker: Rc<Worker>, tls: Option<std::sync::Arc<TlsConfigs>>, own: &Entrance) -> bool {
    let Passed { client, place, ends, announced, early } = passed;
    let from = if announced.is_some() { &AcceptProxy::No } else { &own.proxy_protocol };
    let (place, guest) = match worker.admit_from(front, Wire::New(&client), ends, from, place).await {
        Ok(Some(admitted)) => admitted,
        Ok(None) => return false,
        Err(how) => {
            client.handle().part(how);
            return true;
        }
    };
    let (has_header, idle_ping, proto) = (from.is_on(), own.idle_ping, own.proto);
    let door = Door::at(worker.svc.gate(front), own.socket.clone());
    let (since, session) = (rt::now(), Session::begin(&door, &client, guest.ends.client));
    rt::spawn(async move {
        let _place = place;
        let early = (!early.is_empty()).then(|| Buf::from_vec(early));
        let met = match announced {
            Some(_) => Met { guest, announced, early },
            None => {
                let Some(met) = meet(&client, early, guest, has_header, front, &worker).await else { return };
                met
            }
        };
        let new = Newcomer { front, met, since, session, idle_ping, proto };
        match tls {
            Some(tls) => new.shake_hands(client, &tls, worker).await,
            None => new.talk(client, &worker).await,
        }
    });
    true
}

/// A client whose connection has a place, and that has introduced itself.
struct Newcomer {
    front: FrontId,
    met: Met,
    since: std::time::Instant,
    session: Session,
    idle_ping: Option<Duration>,
    proto: Option<uniproxy_config::model::HttpProto>,
}

impl Newcomer {
    /// Serves it over plain HTTP.
    async fn talk(self, client: rt::TcpStream, w: &Rc<Worker>) {
        let Newcomer { front, met: Met { guest, announced, early }, since, session, idle_ping, proto } = self;
        session.is_of(guest.ends.client);
        let mut conn = ClientConn { announced, ready: rt::now(), idle_ping, proto, ..ClientConn::of(front, guest, since, session) };
        if w.welcomes(&mut conn).await {
            serve_connection(client, early, conn, w).await
        }
    }

    /// Serves it over TLS, with the configuration for the name that it asks for.
    async fn shake_hands(self, tcp: rt::TcpStream, tls: &TlsConfigs, w: Rc<Worker>) {
        let Newcomer { front, met: Met { guest, announced, early }, since, session, idle_ping, proto } = self;
        session.is_of(guest.ends.client);
        let limit = w.svc.opts.handshake_timeout;
        // The group of the configuration the handshake used: a client certificate shown in another
        // group does not count for the requests of this connection (see `admission`).
        let group = std::cell::Cell::new(0);
        let choose = |sni: Option<&str>| {
            let (g, cfg) = tls.for_sni(sni);
            group.set(g);
            cfg
        };
        let accepted = match &tls.gate {
            None => uniproxy_tls::TlsStream::accept_with(tcp, early, choose, limit).await,
            Some(gate) => {
                let ready = async |name: &str| {
                    if let Some(wait) = gate.wait_for(name, guest.ends.client.ip()) {
                        wait.await
                    }
                };
                uniproxy_tls::TlsStream::accept_after(tcp, early, ready, choose, limit).await
            }
        };
        let client = match accepted {
            Ok(client) => client,
            Err(e) => return w.lost(guest.ends, front, handshake_error(&e)),
        };
        let h2 = client.alpn() == Some(b"h2");
        let early = client.early_data().map(|data| crate::early::over_tcp(data, h2, limit));
        let info = ClientTls { group: group.get(), early, ..ClientTls::of(&client) };
        let mut conn = ClientConn {
            tls: Some(Rc::new(info)),
            speaks: if h2 { Speaks::Http2 } else { Speaks::Http1 },
            announced,
            ready: rt::now(),
            idle_ping,
            proto,
            ..ClientConn::of(front, guest, since, session)
        };
        if !w.welcomes(&mut conn).await {
            return;
        }
        if h2 && w.svc.opts.h2_enabled {
            crate::h2::serve_h2(client, rt::small_buf_pool().get(), conn, w).await;
        } else {
            serve_connection(client, None, conn, &w).await;
        }
    }
}

/// The TLS server configurations of a listener for HTTPS: the default one, and those of sites that
/// need another, chosen by SNI after the ClientHello. As with the sites themselves, an exact name
/// goes before a pattern.
pub struct TlsConfigs {
    default: uniproxy_tls::ListenerTls,
    /// Exact host names, lowercase.
    exact: std::collections::HashMap<String, uniproxy_tls::ListenerTls>,
    /// `*.parent` hosts, by the parent, lowercase.
    wildcard: std::collections::HashMap<String, uniproxy_tls::ListenerTls>,
    /// The crt-list lines of the listener: a name that one of them takes uses its group.
    crt: Option<std::sync::Arc<uniproxy_tls::CrtRouter>>,
    /// Who gets certificates for clients that ask for a name without one. `None`: nobody does.
    gate: Option<std::sync::Arc<dyn uniproxy_tls::on_demand::Gate>>,
}

impl TlsConfigs {
    pub fn new(default: std::sync::Arc<rustls::ServerConfig>) -> TlsConfigs {
        TlsConfigs {
            default: uniproxy_tls::ListenerTls::Fixed(default),
            exact: Default::default(),
            wildcard: Default::default(),
            crt: None,
            gate: None,
        }
    }

    /// Clients wait for the certificates that `gate` gets for them.
    pub fn with_gate(mut self, gate: std::sync::Arc<dyn uniproxy_tls::on_demand::Gate>) -> TlsConfigs {
        self.gate = Some(gate);
        self
    }

    /// The crt-list lines: a name that one of them takes uses its group before the sites' ones.
    pub fn with_crt(mut self, router: std::sync::Arc<uniproxy_tls::CrtRouter>) -> TlsConfigs {
        self.crt = Some(router);
        self
    }

    /// Uses `cfg` for SNI `host` (`*.example.com` covers one label).
    pub fn add(&mut self, host: &str, cfg: std::sync::Arc<rustls::ServerConfig>) {
        self.put(host, uniproxy_tls::ListenerTls::Fixed(cfg));
    }

    /// Uses the configuration that a commit of CA or CRL files replaces, for SNI `host`.
    pub fn add_live(&mut self, host: &str, live: uniproxy_tls::LiveConfig) {
        self.put(host, uniproxy_tls::ListenerTls::Live(live));
    }

    fn put(&mut self, host: &str, tls: uniproxy_tls::ListenerTls) {
        let host = host.to_ascii_lowercase();
        if host == "*" {
            self.default = tls;
        } else if let Some(parent) = host.strip_prefix("*.") {
            self.wildcard.insert(parent.to_owned(), tls);
        } else {
            self.exact.insert(host, tls);
        }
    }

    /// The configuration of a handshake that starts now, for the SNI it asked for, and the group
    /// of crt-list lines that it uses (0: the listener's own, and the sites' configurations).
    pub(crate) fn for_sni(&self, sni: Option<&str>) -> (usize, std::sync::Arc<rustls::ServerConfig>) {
        if let Some(claimed) = self.crt.as_ref().and_then(|r| r.claim(sni)) {
            return claimed;
        }
        let Some(name) = sni.map(str::to_ascii_lowercase) else { return (0, self.default.get()) };
        let by_parent = || self.wildcard.get(name.split_once('.').filter(|(label, _)| !label.is_empty())?.1);
        (0, self.exact.get(&name).or_else(by_parent).unwrap_or(&self.default).get())
    }
}

/// A new connection, before its first own byte.
struct Met {
    guest: Guest,
    /// The fields of the PROXY header, if the client sends one.
    announced: Option<Tlvs>,
    /// What has already come after the header.
    early: Option<Buf>,
}

/// Who is at the ends of a new connection: those of the socket, or with `proxy_protocol`, or if a
/// rule expects it, what the PROXY header says that the client sent first (read within the head
/// timeout). `early`: what has been read from it already. `None` closes the connection.
async fn meet(client: &rt::TcpStream, early: Option<Buf>, guest: Guest, proxy_protocol: bool, front: FrontId, w: &Rc<Worker>) -> Option<Met> {
    if !proxy_protocol && !guest.expects_proxy {
        return Some(Met { guest, announced: None, early });
    }
    match read_greeting(client, early, guest.ends, w.svc.opts.head_timeout).await {
        Ok(Greeting { ends, tlvs, rest }) => Some(Met { guest: Guest { ends: canonical_ends(ends), ..guest }, announced: Some(tlvs), early: rest }),
        Err(e) => {
            w.lost(guest.ends, front, e);
            None
        }
    }
}
