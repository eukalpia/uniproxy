//! The PROXY protocol header a server gets first on a connection made for it (HAProxy
//! `send-proxy`). It names the client whose request opened the connection, so such a connection
//! may serve only those who would be announced in the same words: the pool and the shared HTTP/2
//! connections key on the header.

use std::rc::Rc;
use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_addr::Addr;
use uniproxy_config::model::{Backend, ProxyV2};
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::RuleInfo;

use crate::proxy_protocol::{self, ProxyHeader, Shown, Ssl, V2, kind};
use crate::tcp::SendProxy;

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
        Introduction { version, more: None }
    }
}

impl Introduction {
    /// As the configuration of the server says.
    pub fn compile(b: &Backend, acls: &AclSet) -> Result<Introduction, String> {
        let version = SendProxy::from(b.send_proxy);
        let Some(wants) = &b.proxy_v2 else { return Ok(version.into()) };
        let of = |text: &str| LogFmt::compile(text, acls, false).map_err(|e| e.message);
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
        Ok(Introduction { version, more: Some(Arc::new(more)) })
    }

    pub fn version(&self) -> SendProxy {
        self.version
    }

    /// Whether [`announce`](Self::announce) needs to know more than the addresses.
    pub fn asks(&self) -> bool {
        self.more.is_some()
    }

    /// The header for a connection on behalf of `client`, of which `known` is known; `None`: the
    /// server gets none. Without a client (health checks) it names no address.
    pub fn announce(&self, client: Option<Client<'_>>, known: Option<&dyn Ctx>) -> Option<Announce> {
        let ends = client.and_then(|c| c.header());
        let mut line = Vec::new();
        match (self.version, &ends) {
            (SendProxy::Off, _) => return None,
            (SendProxy::V1, Some(h)) => proxy_protocol::encode_v1(h, &mut line),
            (SendProxy::V1, None) => proxy_protocol::encode_v1_unknown(&mut line),
            (SendProxy::V2, h) => {
                let mut v2 = V2::to(h.as_ref());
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
        Some(Announce(line.into()))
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
            v2.ssl(Ssl { used: known.ssl_fc(), cert: known.ssl_client_cert().map(|_| shown) }, &known_of);
        }
        for (kind, fmt) in &self.fields {
            v2.field(*kind, &value(fmt));
        }
    }
}

/// The header that a connection was opened with.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Announce(Rc<[u8]>);

impl Announce {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
