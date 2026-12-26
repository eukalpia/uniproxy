//! What a client tells of itself before its first own byte: the PROXY header of the proxy in
//! front (`proxy_protocol: accept`), and its TLS handshake.

use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_acl::conn_error::ConnError;
use uniproxy_acl::ctx::{CertFaults, TlsSession};
use uniproxy_acl::fact::{Fact, TlsKey};
use uniproxy_acl::sample::Sample;
use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, TcpStream};
use uniproxy_rules::ClientEdits;
use uniproxy_tls::{ClientChain, Negotiated, Presented, Secret, SessionKeys, TlsStream};

use crate::proxy_protocol::{self, ProxyError, ProxyInfo, Tlvs};

/// Who is at the two ends of a client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ends {
    pub client: Addr,
    pub local: Option<Addr>,
}

/// The address that everything after this knows a client by. The system gives an IPv4 address as one
/// (see `uniproxy-io`); a header may write it as `::ffff:192.0.2.1`, and it is the same client.
fn canonical(addr: SocketAddr) -> Addr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port()).into()
}

impl Ends {
    /// What a PROXY header says about them. `LOCAL` (health checks) means the socket's own.
    fn told(self, info: ProxyInfo) -> Ends {
        match info {
            ProxyInfo::Proxied(h) => Ends { client: canonical(h.src), local: Some(canonical(h.dst)) },
            ProxyInfo::Local => self,
        }
    }

    /// Where rules have moved them (`set-src`, `set-dst`), which give an IPv4 address as one.
    pub fn moved(&mut self, by: &ClientEdits) {
        if by.src.is_moved()
            && let Some(client) = by.src.over(self.client.inet())
        {
            self.client = client.into();
        }
        if by.dst.is_moved() {
            self.local = by.dst.over(self.local.and_then(Addr::inet)).map(Addr::from);
        }
    }
}

/// A PROXY header that was accepted.
#[derive(Debug)]
pub struct Greeting {
    /// The ends as it names them.
    pub ends: Ends,
    pub tlvs: Tlvs,
    /// The bytes that have come after it already.
    pub rest: Option<Buf>,
}

/// Reads the client's PROXY header within `limit`. `early`: what has been read from the client already.
pub async fn read_greeting(client: &TcpStream, early: Option<Buf>, ends: Ends, limit: Duration) -> Result<Greeting, ConnError> {
    let header = async {
        // The longest header that is accepted fits in one of the pool.
        let mut buf = match early {
            Some(early) if !early.is_empty() => early,
            _ => receive(client, rt::buf_pool().get()).await?,
        };
        loop {
            let parsed = proxy_protocol::parse(buf.as_slice()).map_err(|e| match e {
                ProxyError::NotProxyHeader => ConnError::ProxyNotHeader,
                _ => ConnError::ProxyBadHeader,
            })?;
            if let Some((info, len)) = parsed {
                let tlvs = proxy_protocol::fields_of(&buf.as_slice()[..len]);
                buf.advance(len);
                return Ok(Greeting { ends: ends.told(info), tlvs, rest: (!buf.is_empty()).then_some(buf) });
            }
            if buf.spare_mut().is_empty() {
                let mut larger = rt::buf_pool().get();
                if larger.append(buf.as_slice()) < buf.len() {
                    return Err(ConnError::ProxyBadHeader);
                }
                buf = larger;
            }
            buf = receive(client, buf).await?;
        }
    };
    rt::timeout(limit, header).await.unwrap_or(Err(ConnError::ProxyTimeout))
}

/// More of a PROXY header, behind what `buf` has of it.
async fn receive(client: &TcpStream, buf: Buf) -> Result<Buf, ConnError> {
    let (got, buf) = client.recv(buf).await;
    match got {
        Ok(1..) => Ok(buf),
        _ if buf.is_empty() => Err(ConnError::ProxyEmpty),
        _ => Err(ConnError::ProxyAbort),
    }
}

/// What an error of [`TlsStream::accept_with`] says of the client.
pub fn handshake_error(e: &io::Error) -> ConnError {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, TimedOut, UnexpectedEof};
    match e.kind() {
        TimedOut => ConnError::TlsTimeout,
        UnexpectedEof => ConnError::TlsEmpty,
        ConnectionReset | ConnectionAborted | BrokenPipe => ConnError::TlsAbort,
        _ => ConnError::TlsHandshake,
    }
}

/// A handshake that is not over, although the client has been heard already (early data, HAProxy `allow-0rtt`).
pub trait Unfinished: std::fmt::Debug {
    /// Whether what the client says may still be the repetition of what somebody has recorded.
    fn is_pending(&self) -> bool;
    /// Goes on with the handshake to its end. `false`: it does not come. For the task of the client only.
    fn finish<'a>(&'a self) -> std::pin::Pin<Box<dyn Future<Output = bool> + 'a>>;
    /// The same for others: waits until the client's own task has come there.
    fn passes<'a>(&'a self) -> std::pin::Pin<Box<dyn Future<Output = bool> + 'a>>;
}

/// What the TLS handshake with a client has told.
#[derive(Debug, Clone, Default)]
pub struct ClientTls {
    pub sni: Option<String>,
    pub alpn: Option<Vec<u8>>,
    /// The client's certificate (DER), with mutual TLS: verified, or let pass with the errors that `session` tells.
    pub cert: Option<Vec<u8>>,
    pub session: Option<TlsSession>,
    /// The certificate that the client was shown.
    pub shown: Option<Presented>,
    /// The ClientHello as the client sent it; only when the rules read it.
    pub hello: Option<Vec<u8>>,
    /// The certificates of the client; only when the rules read chains.
    pub chain: Option<ClientChain>,
    /// The crt-list group whose configuration the handshake used (0: the listener's own).
    pub group: usize,
    /// The keys of the session, if the operator has them kept.
    pub keys: Option<SessionKeys>,
    /// The client has sent early data.
    pub early: Option<std::rc::Rc<dyn Unfinished>>,
}

impl ClientTls {
    pub fn of(client: &TlsStream) -> ClientTls {
        ClientTls {
            sni: client.sni().map(str::to_owned),
            alpn: client.alpn().map(<[u8]>::to_vec),
            cert: client.peer_cert_der().map(|c| c.as_ref().to_vec()),
            session: client.negotiated().map(session_of),
            shown: client.presented().cloned(),
            hello: client.client_hello().map(<[u8]>::to_vec),
            chain: client.client_chain().cloned(),
            group: 0,
            keys: client.session_keys().cloned(),
            early: None,
        }
    }

    /// The handshake, if it is not over.
    pub fn pending(&self) -> Option<&std::rc::Rc<dyn Unfinished>> {
        self.early.as_ref().filter(|early| early.is_pending())
    }

    pub fn own_cert(&self) -> Option<&[u8]> {
        self.shown.as_ref()?.der()
    }

    /// The configured name of the certificate that was shown, when it is kept.
    pub fn own_name(&self) -> Option<&str> {
        self.shown.as_ref()?.name()
    }

    /// The facts that are kept of the handshake: `ssl_fc_*` hello, `ssl_c_chain_der`, `ssl_c_r_dn` and
    /// `ssl_fc_crtname`. Other facts are not here.
    pub fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        match which {
            Fact::ClientHello => Some(Sample::Bin(Cow::Borrowed(self.hello.as_deref()?))),
            Fact::ClientChain => Some(Sample::Bin(Cow::Borrowed(self.chain.as_ref()?.der()?))),
            Fact::ClientRoot => Some(Sample::Bin(Cow::Borrowed(self.chain.as_ref()?.root()?))),
            Fact::CrtName => Some(Sample::Str(Cow::Borrowed(self.own_name()?.as_bytes()))),
            Fact::ClientKey(which) => key_of(self.keys.as_ref()?, which),
            Fact::EarlyData => Some(Sample::Bool(self.early.as_ref()?.is_pending())),
            _ => None,
        }
    }
}

/// Tells the TLS layer what the compiled rules, log formats and ACLs read, so that a handshake
/// keeps only that, and the event loop whether to measure what the tasks cost (see `uniproxy_acl::wanted`). Call it once a configuration is compiled, before
/// its listeners accept.
pub fn keep_what_rules_read() {
    let w = uniproxy_acl::fetch::wanted();
    uniproxy_tls::set_keep(uniproxy_tls::Keep {
        client_hello: w.client_hello,
        certs: w.chains,
        server_name: w.server_name,
        cert_name: w.cert_name,
    });
    if w.task_cost {
        uniproxy_rt::measure_tasks();
    }
}

/// One of the keys of a session, for the rules.
pub fn key_of(keys: &SessionKeys, which: TlsKey) -> Option<Sample<'_>> {
    let secret = match which {
        TlsKey::Random => return Some(Sample::Bin(Cow::Borrowed(keys.client_random()))),
        TlsKey::Master => Secret::Master,
        TlsKey::ClientEarlyTraffic => Secret::ClientEarlyTraffic,
        TlsKey::ClientHandshakeTraffic => Secret::ClientHandshakeTraffic,
        TlsKey::ServerHandshakeTraffic => Secret::ServerHandshakeTraffic,
        TlsKey::ClientTraffic0 => Secret::ClientTraffic0,
        TlsKey::ServerTraffic0 => Secret::ServerTraffic0,
        TlsKey::Exporter => Secret::Exporter,
    };
    keys.secret(secret).map(|secret| Sample::Bin(Cow::Borrowed(secret)))
}

/// The TLS session of a completed handshake, as the rules see it.
pub fn session_of(n: Negotiated) -> TlsSession {
    let uniproxy_tls::Faults { leaf, ca, ca_depth, last } = n.faults;
    let faults = CertFaults { leaf, ca, ca_depth, last };
    TlsSession { protocol: n.protocol, cipher: n.cipher, key_bits: n.key_bits, resumed: n.resumed, curve: n.curve, faults }
}
