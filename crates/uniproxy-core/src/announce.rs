//! What a connection to a server says of the client that it is made for: the PROXY protocol header
//! that comes first (HAProxy `send-proxy`), the name for TLS if it is taken from the request
//! (`sni <expression>`), the address that it comes from if that is the client's (`usesrc`), the
//! marks on its packets, and the group of requests that it is for (`pool-conn-name`). Such a connection may serve only those who would be announced in the same
//! words: the pool and the shared HTTP/2 connections key on them.

use std::rc::Rc;
use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_addr::Addr;
use uniproxy_config::model::{Backend, BackendTls, ProxyV2, ServerSocket, Sni};
use uniproxy_rules::{LogFmt, Packets};
use uniproxy_rules::logfmt::RuleInfo;
use uniproxy_tls::ServerName;

use crate::proxy_protocol::{self, ProxyHeader, Shown, Ssl, V2, kind};
use crate::tcp::SendProxy;
use crate::way::{Mask, Origin};

/// Who a connection is made for: the addresses of the client connection, and the protocol that
/// was agreed on in its TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client<'a> {
    pub src: Addr,
    pub dst: Addr,
    pub alpn: Option<&'a [u8]>,
}

impl Client<'_> {
    pub fn new(src: Addr, dst: Addr) -> Client<'static> {
        Client { src, dst, alpn: None }
    }

    /// `None` for a client of a unix socket: it has no such addresses.
    fn header(&self) -> Option<ProxyHeader> {
        Some(ProxyHeader { src: self.src.inet()?, dst: self.dst.inet()? })
    }
}

/// How a server is told of its clients.
#[derive(Debug, Clone, Default)]
pub struct Introduction {
    version: SendProxy,
    more: Option<Arc<More>>,
    name: Option<Arc<NameOf>>,
    mask: Option<Arc<Mask>>,
    group: Option<Arc<Group>>,
}

/// HAProxy `pool-conn-name`: requests for which this gives the same share connections.
struct Group(LogFmt);

impl Group {
    /// `None` if that gives nothing.
    fn of(&self, known: &dyn Ctx) -> Option<Rc<[u8]>> {
        let mut name = Vec::new();
        self.0.render_raw(known, &RuleInfo(known), &mut Scratch::default(), &mut name);
        (!name.is_empty()).then(|| name.into())
    }
}

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Group")
    }
}

/// The name for TLS that each request, or each client of a TCP listener, has of its own.
struct NameOf(LogFmt);

impl NameOf {
    /// `None` if that gives no name: the server's own one is taken then, and never none at all.
    fn of(&self, known: &dyn Ctx) -> Option<ServerName<'static>> {
        let mut name = Vec::new();
        self.0.render_raw(known, &RuleInfo(known), &mut Scratch::default(), &mut name);
        name.make_ascii_lowercase();
        ServerName::try_from(String::from_utf8(name).ok()?).ok()
    }
}

impl std::fmt::Debug for Mask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mask")
    }
}

impl std::fmt::Debug for NameOf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NameOf")
    }
}

/// What a v2 header says besides the addresses (`proxy_v2`).
struct More {
    wants: ProxyV2,
    name: LogFmt,
    signed_with: LogFmt,
    /// The fields of the configuration, by their types.
    fields: Vec<(u8, LogFmt)>,
}

impl std::fmt::Debug for More {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.wants.fmt(f)
    }
}

impl From<SendProxy> for Introduction {
    fn from(version: SendProxy) -> Introduction {
        Introduction { version, ..Introduction::default() }
    }
}

impl Introduction {
    /// As the configuration of the server says, on a route with these `backend_tls` and
    /// `server_socket`.
    pub fn compile(b: &Backend, tls: &BackendTls, socket: &ServerSocket, acls: &AclSet) -> Result<Introduction, String> {
        let version = SendProxy::from(b.send_proxy);
        let name = match &b.tls_as(tls).sni {
            Some(Sni::Format(text)) if b.tls => {
                let fmt = LogFmt::compile(text, acls, false).map_err(|e| format!("backend_tls.sni {text}: {}", e.message))?;
                Some(Arc::new(NameOf(fmt)))
            }
            _ => None,
        };
        let mask = b.socket_as(socket).transparent.as_ref().map(|t| Mask::compile(t, acls)).transpose()?.map(Arc::new);
        let of = |text: &str| LogFmt::compile(text, acls, false).map_err(|e| e.message);
        let group = b.pool_name.as_ref().map(|text| of(text).map_err(|e| format!("pool_name {text}: {e}"))).transpose()?;
        let group = group.map(|fmt| Arc::new(Group(fmt)));
        let Some(wants) = &b.proxy_v2 else { return Ok(Introduction { version, more: None, name, mask, group }) };
        let field = |(kind, text): &(u8, uniproxy_config::model::RuleText)| {
            let fmt = of(&text.text).map_err(|e| format!("{}:{}: proxy_v2.fields {kind:#04x}: {e}", text.file, text.line))?;
            Ok::<_, String>((*kind, fmt))
        };
        let more = More {
            wants: wants.clone(),
            name: of("%[ssl_c_s_dn(cn)]")?,
            signed_with: of("%[ssl_f_sig_alg]")?,
            fields: wants.fields.iter().map(field).collect::<Result<_, _>>()?,
        };
        Ok(Introduction { version, more: Some(Arc::new(more)), name, mask, group })
    }

    /// Whether the server sees an address that is not ours.
    pub fn is_masked(&self) -> bool {
        self.mask.is_some()
    }

    pub fn version(&self) -> SendProxy {
        self.version
    }

    /// Whether [`announce`](Self::announce) needs to know more than the addresses.
    pub fn asks(&self) -> bool {
        self.more.is_some() || self.name.is_some() || self.group.is_some() || self.mask.as_ref().is_some_and(|m| m.asks())
    }

    /// What a connection on behalf of `client` says, of which `known` is known; `None`: the same as
    /// for everybody. Without both (health checks) it names no address, and has our own.
    pub fn announce(&self, client: Option<Client<'_>>, known: Option<&dyn Ctx>) -> Option<Announce> {
        self.announce_as(client, known, V2::to)
    }

    /// The same for a client that sends datagrams. (Only version 2 of the header can say that.)
    pub fn announce_datagrams(&self, client: Option<Client<'_>>, known: Option<&dyn Ctx>) -> Option<Announce> {
        self.announce_as(client, known, V2::to_datagrams)
    }

    fn announce_as(&self, client: Option<Client<'_>>, known: Option<&dyn Ctx>, v2: fn(Option<&ProxyHeader>) -> V2) -> Option<Announce> {
        let header = self.header(client, known, v2);
        let name = known.and_then(|known| self.name.as_ref()?.of(known));
        let origin = self.mask.as_ref().filter(|_| client.is_some() || known.is_some()).map(|m| m.of(client, known));
        let group = known.and_then(|known| self.group.as_ref()?.of(known));
        let own = header.is_some() || name.is_some() || origin.is_some() || group.is_some();
        own.then_some(Announce { header, name, origin, packets: Packets::default(), group })
    }

    fn header(&self, client: Option<Client<'_>>, known: Option<&dyn Ctx>, v2: fn(Option<&ProxyHeader>) -> V2) -> Option<Rc<[u8]>> {
        let ends = client.and_then(|c| c.header());
        let mut line = Vec::new();
        match (self.version, &ends) {
            (SendProxy::Off, _) => return None,
            (SendProxy::V1, Some(h)) => proxy_protocol::encode_v1(h, &mut line),
            (SendProxy::V1, None) => proxy_protocol::encode_v1_unknown(&mut line),
            (SendProxy::V2, h) => {
                let mut v2 = v2(h.as_ref());
                if self.more.as_ref().is_some_and(|m| m.wants.checksum) {
                    v2.checksum();
                }
                if let Some(protocol) = client.and_then(|c| c.alpn) {
                    v2.field(kind::ALPN, protocol);
                }
                if let (Some(more), Some(known)) = (&self.more, known) {
                    more.tell(known, &mut v2);
                }
                line = v2.done();
            }
        }
        Some(line.into())
    }
}

impl More {
    fn tell(&self, known: &dyn Ctx, v2: &mut V2) {
        let mut scratch = Scratch::default();
        let mut value = |fmt: &LogFmt| {
            let mut out = Vec::new();
            fmt.render_raw(known, &RuleInfo(known), &mut scratch, &mut out);
            out
        };
        if self.wants.authority {
            // What the proxy before us was asked for counts more than what it asked us for.
            let told = known.fact(Fact::Announced(kind::AUTHORITY));
            let name = match &told {
                Some(Sample::Str(name)) => Some(&**name),
                _ => known.ssl_sni(),
            };
            name.map(|name| v2.field(kind::AUTHORITY, name));
        }
        if self.wants.unique_id
            && let Some(id) = known.unique_id()
        {
            v2.field(kind::UNIQUE_ID, id);
        }
        if self.wants.tls {
            let session = known.tls_session();
            let name = if self.wants.tls_cn { value(&self.name) } else { Vec::new() };
            let signed_with = if self.wants.cert_sig_alg { value(&self.signed_with) } else { Vec::new() };
            let own = known.ssl_front_cert().filter(|_| self.wants.cert_key_alg);
            let key = own.map(uniproxy_tls::key_algorithm).unwrap_or_default();
            let of_session = |get: fn(uniproxy_acl::ctx::TlsSession) -> Option<&'static str>| session.and_then(get).unwrap_or_default().as_bytes();
            let more = [
                (kind::SSL_VERSION, of_session(|s| Some(s.protocol))),
                (kind::SSL_CN, &name[..]),
                (kind::SSL_KEY_ALG, key.as_bytes()),
                (kind::SSL_SIG_ALG, &signed_with[..]),
                (kind::SSL_CIPHER, if self.wants.tls_cipher { of_session(|s| s.cipher) } else { b"" }),
            ];
            let known_of: Vec<_> = more.into_iter().filter(|(_, v)| !v.is_empty()).collect();
            let shown = if session.is_some_and(|s| s.resumed) { Shown::Before } else { Shown::Now };
            let fault = session.map_or(0, |s| u32::from(s.faults.last));
            v2.ssl(Ssl { used: known.ssl_fc(), cert: known.ssl_client_cert().map(|_| shown), fault }, &known_of);
        }
        for (kind, fmt) in &self.fields {
            v2.field(*kind, &value(fmt));
        }
    }
}

/// What a connection was opened with.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Announce {
    header: Option<Rc<[u8]>>,
    name: Option<ServerName<'static>>,
    origin: Option<Origin>,
    packets: Packets,
    /// The server hears nothing of this.
    group: Option<Rc<[u8]>>,
}

impl Announce {
    /// The same with what rules want of the packets, for a connection that says `this`.
    pub fn marked(this: Option<Announce>, packets: Packets) -> Option<Announce> {
        if packets == Packets::default() { this } else { Some(Announce { packets, ..this.unwrap_or_default() }) }
    }

    /// The PROXY header; empty if the server gets none.
    pub fn header(&self) -> &[u8] {
        self.header.as_deref().unwrap_or_default()
    }

    /// The name for SNI, which the certificate has to have, if it is not the server's own.
    pub fn name(&self) -> Option<&ServerName<'static>> {
        self.name.as_ref()
    }

    /// The address that it comes from, if it is not the same for everybody.
    pub(crate) fn origin(&self) -> Option<Origin> {
        self.origin
    }

    pub(crate) fn packets(&self) -> Packets {
        self.packets
    }
}
