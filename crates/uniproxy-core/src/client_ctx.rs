//! What the rules see of a client before its first request: one that has just come, and one that has
//! introduced itself.

use std::io;
use std::net::SocketAddr;

use uniproxy_acl::ctx::{Ctx, FrontConn, StickTables, TlsSession};
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_rt::TcpStream;
use uniproxy_rules::{ClientEdits, Priority, Vars};

use crate::agents::SpoeStreamState;
use crate::greeting::{ClientTls, Ends};
use crate::proxy_protocol::Tlvs;
use crate::sessions::{Session, Way};
use crate::stick::StickState;

/// What rules and logs read of the proxy around a client: the counters, and the names.
pub trait Around {
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64>;
    fn fact(&self, which: Fact) -> Option<Sample<'_>>;
}

/// The way to the client.
#[derive(Clone, Copy)]
pub enum Wire<'a> {
    /// There is none yet, only the first datagram of a client of QUIC.
    Datagram,
    /// It has just come, and may not stay.
    New(&'a TcpStream),
    /// The same, but without a socket of its own.
    NewOver(&'a dyn Way),
    Session(&'a Session),
}

impl Wire<'_> {
    fn fact(&self, which: Fact) -> Option<Sample<'static>> {
        match (self, which) {
            (Wire::New(client), Fact::ClientPath(what)) => crate::path::sample(&client.path(), what),
            (Wire::New(client), Fact::ClientSyn) => Some(Sample::Bin(client.handle().saved_syn()?.into())),
            (Wire::NewOver(way), Fact::ClientPath(what)) => crate::path::sample(&way.path(), what),
            (Wire::Datagram | Wire::New(_) | Wire::NewOver(_), _) => None,
            (Wire::Session(session), _) => session.fact(which),
        }
    }

    /// Carries out `set-fc-mark` and `set-fc-tos`. That marks can be set is checked when the
    /// process starts; one that cannot be set on this connection, because the client has gone,
    /// does no harm.
    pub fn follow(&self, by: &ClientEdits) {
        let _ = by.packets.mark.map(|mark| self.mark(mark));
        let _ = by.packets.tos.map(|tos| self.tos(tos));
    }

    fn mark(&self, mark: u32) -> io::Result<()> {
        match self {
            Wire::New(client) => client.handle().mark(mark),
            Wire::Datagram | Wire::NewOver(_) => Ok(()),
            Wire::Session(session) => session.mark(mark),
        }
    }

    fn tos(&self, tos: u8) -> io::Result<()> {
        match self {
            Wire::New(client) => client.handle().tos(tos),
            Wire::Datagram | Wire::NewOver(_) => Ok(()),
            Wire::Session(session) => session.tos(tos),
        }
    }
}

#[derive(Clone, Copy)]
pub struct ClientCtx<'a> {
    pub around: &'a dyn Around,
    pub ends: Ends,
    pub wire: Wire<'a>,
    /// What its TLS handshake has told.
    pub tls: Option<&'a ClientTls>,
    /// The fields of its PROXY header.
    pub announced: Option<&'a Tlvs>,
    pub vars: &'a Vars,
    /// What it has in the stick tables.
    pub stick: Option<&'a StickState>,
    /// The first bytes, for the rules that read them, and whether more may come.
    pub payload: Option<&'a [u8]>,
    /// The first bytes of the server, for `tcp-response` rules (`res.payload`).
    pub response: Option<&'a [u8]>,
    pub may_change: bool,
    /// Per-stream SPOE state (disabled engines, cumulative processing ms), when SPOE ran.
    pub spoe: Option<&'a SpoeStreamState>,
    /// What the rules have made of its place in the queue.
    pub priority: Priority,
}

impl Ctx for ClientCtx<'_> {
    fn ssl_fc(&self) -> bool {
        self.tls.is_some()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.tls?.sni.as_deref().map(str::as_bytes)
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.tls?.alpn.as_deref()
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.tls?.cert.as_deref()
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.tls?.own_cert()
    }
    fn tls_session(&self) -> Option<TlsSession> {
        self.tls?.session
    }
    fn front_conn(&self) -> Option<FrontConn> {
        Some(front_conn(self.announced))
    }
    fn src(&self) -> Option<SocketAddr> {
        self.ends.client.inet()
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.ends.local?.inet()
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.around.counter(name, arg)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        match which {
            Fact::Announced(kind) => Some(Sample::Str(self.announced?.get(kind)?.into())),
            Fact::ClientHello | Fact::ClientChain | Fact::ClientRoot | Fact::CrtName | Fact::EarlyData | Fact::ClientKey(_) => self.tls?.fact(which),
            Fact::ClientPath(_) | Fact::ClientSyn | Fact::ClientGlitches | Fact::ClientStreams => self.wire.fact(which),
            Fact::PriorityClass => Some(Sample::Int(self.priority.class().into())),
            Fact::PriorityOffset => Some(Sample::Int(self.priority.offset_ms().into())),
            _ => self.around.fact(which),
        }
    }
    fn stick_tables(&self) -> Option<&dyn StickTables> {
        self.stick.map(|s| s as &dyn StickTables)
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        self.vars.get(name)
    }
    fn req_payload(&self) -> Option<&[u8]> {
        self.payload
    }
    fn res_payload(&self) -> Option<&[u8]> {
        self.response
    }
    fn payload_may_change(&self) -> bool {
        self.may_change
    }
    fn spoe_disabled(&self, engine: &str) -> bool {
        self.spoe.is_some_and(|s| s.is_disabled(engine))
    }
    fn spoe_total_ms(&self, engine: &str) -> u64 {
        self.spoe.map_or(0, |s| s.total_ms(engine))
    }
}

/// What the fetches on the client's connection see of one that carries no HTTP.
pub fn front_conn(announced: Option<&Tlvs>) -> FrontConn {
    FrontConn { http_major: 1, received_proxy: announced.is_some(), streams_limit: Some(1) }
}
