//! What ACLs and rules see of a request or response (`uniproxy_acl::ctx::Ctx`), built over
//! the already-parsed head without copying it.

use std::borrow::Cow;
use std::net::SocketAddr;

use uniproxy_acl::ctx::{BackConn, Ctx, FrontConn, Timers, TlsSession};
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_tls::SessionKeys;
use uniproxy_addr::Addr;
use uniproxy_core::greeting::ClientTls;
use uniproxy_core::proxy_protocol::Tlvs;
use uniproxy_core::sessions::Session;
use uniproxy_h1::{Header, Request, Version};
use uniproxy_rt::TcpStream;

use crate::client_conn::Speaks;
use crate::exchange::Exchange;
use crate::head::method_bytes;
use crate::place::{Known, Place};
use crate::timeline::{Arrival, Stages};

/// Connection facts that do not change between requests.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnInfo<'a> {
    pub peer: Addr,
    pub local: Option<Addr>,
    /// `None` on plain connections.
    pub tls: Option<&'a ClientTls>,
    /// The fields of the PROXY header, if one came first.
    pub announced: Option<&'a Tlvs>,
    pub session: &'a Session,
}

impl<'a> ConnInfo<'a> {
    /// What only the connection itself knows.
    pub fn fact(&self, which: Fact) -> Option<Sample<'a>> {
        match which {
            Fact::ClientPath(_) | Fact::ClientSyn | Fact::ClientGlitches | Fact::ClientStreams => self.session.fact(which),
            _ => self.tls?.fact(which),
        }
    }

    pub fn sni(&self) -> Option<&'a [u8]> {
        self.tls?.sni.as_deref().map(str::as_bytes)
    }

    pub fn alpn(&self) -> Option<&'a [u8]> {
        self.tls?.alpn.as_deref()
    }

    /// The verified client certificate (DER), with mutual TLS.
    pub fn client_cert(&self) -> Option<&'a [u8]> {
        self.tls?.cert.as_deref()
    }

    /// The certificate that the client was shown (DER).
    pub fn own_cert(&self) -> Option<&'a [u8]> {
        self.tls?.own_cert()
    }

    pub fn session(&self) -> Option<TlsSession> {
        self.tls?.session
    }

    pub fn front(&self, speaks: Speaks) -> FrontConn {
        FrontConn {
            http_major: speaks.major(),
            received_proxy: self.announced.is_some(),
            // HTTP/2 and HTTP/3 negotiate their limit with the client, which is not kept.
            streams_limit: (speaks == Speaks::Http1).then_some(1),
        }
    }
}

/// The backend connection that answered a response, for `http-response` rules.
pub(crate) struct BackendView<'a> {
    pub conn: BackConn,
    /// The ALPN protocol the backend selected, on TLS connections.
    pub alpn: Option<&'a [u8]>,
    /// The certificate chain the backend presented (DER, leaf first), when the rules read chains.
    pub cert_chain: Option<&'a [u8]>,
    /// The SNI name sent to the backend, when the rules read it.
    pub sni: Option<&'a [u8]>,
    /// The keys of the session, if the operator has them kept.
    pub keys: Option<&'a SessionKeys>,
    pub socket: &'a TcpStream,
    pub usage: Usage,
}

/// How a connection to a server is used, and how the server keeps to the protocol.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Usage {
    /// The number of the request's stream, or how many requests the connection has carried with this
    /// one.
    pub stream: u32,
    /// The requests on it at the moment.
    pub streams: usize,
    pub glitches: u32,
}

impl Usage {
    pub fn fact(self, which: Fact) -> Option<Sample<'static>> {
        match which {
            Fact::ServerStream => Some(Sample::Int(self.stream.into())),
            Fact::ServerStreams => Some(Sample::Int(self.streams as i64)),
            Fact::ServerGlitches => Some(Sample::Int(self.glitches.into())),
            _ => None,
        }
    }
}

impl BackendView<'_> {
    /// `ssl_s_*` and `ssl_bc_sni`: what the backend connection kept for the rules. And the way to it.
    pub fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        match which {
            Fact::BackendChain => Some(Sample::Bin(Cow::Borrowed(self.cert_chain?))),
            Fact::BackendSni => Some(Sample::Str(Cow::Borrowed(self.sni?))),
            Fact::ServerKey(which) => uniproxy_core::greeting::key_of(self.keys?, which),
            Fact::ServerPath(what) => uniproxy_core::path::sample(&self.socket.path(), what),
            _ => self.usage.fact(which),
        }
    }
}

/// Userlist checks for one request. A check that needs a password hash cannot run inside
/// rule evaluation (it would block the event loop): it is recorded in `pending`, the rules stop
/// there ([`Ctx::undecided`]), and go on once the pool has answered, with the answer in `known`.
pub(crate) struct AuthCtx<'a> {
    pub lists: &'a std::collections::HashMap<String, std::sync::Arc<uniproxy_auth::Userlist>>,
    /// The request's `Authorization` value.
    pub header: Option<&'a [u8]>,
    /// Userlists already verified off-thread for this request: (name, user).
    pub known: &'a [(String, Option<String>)],
    /// The first user whose password was right.
    pub confirmed: &'a std::cell::OnceCell<String>,
    pub pending: std::cell::RefCell<Option<String>>,
}

impl AuthCtx<'_> {
    fn user(&self, list: &str) -> Option<&str> {
        let user = self.check(list);
        if let Some(name) = user {
            self.confirmed.get_or_init(|| name.to_string());
        }
        user
    }

    fn check(&self, list: &str) -> Option<&str> {
        if let Some((_, u)) = self.known.iter().find(|(n, _)| n == list) {
            return u.as_deref();
        }
        let ul = self.lists.get(list)?;
        match ul.check_cached(self.header) {
            Some(r) => r,
            None => {
                self.pending.borrow_mut().get_or_insert_with(|| list.to_string());
                None
            }
        }
    }
}

/// A request as seen by `http-request` rules and ACLs.
#[derive(Clone, Copy)]
pub(crate) struct ReqCtx<'a> {
    pub conn: ConnInfo<'a>,
    pub came: Arrival,
    pub req: &'a Request<'a, 'a>,
    pub auth: Option<&'a AuthCtx<'a>>,
    /// What it arrived over: `req.ver` is `2.0` for HTTP/2, `3.0` for HTTP/3.
    pub speaks: Speaks,
    pub place: Place<'a>,
    /// What is kept of the request: its id, captures, tracked stick-table entries, variables.
    pub txn: Option<&'a crate::txn::Txn>,
    /// The beginning of the request body, for sites whose rules look at it.
    pub body: Option<&'a [u8]>,
}

impl<'a> ReqCtx<'a> {
    fn known(&self, ex: Option<&'a Exchange>) -> Known<'_> {
        Known { place: self.place, came: &self.came, txn: self.txn, ex, announced: self.conn.announced }
    }
}

impl Ctx for ReqCtx<'_> {
    fn debug_event(&self, prefix: &str, sample: &[u8]) {
        self.place.debug_line(prefix, sample);
    }
    fn req_body(&self) -> Option<&[u8]> {
        self.body
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.txn?.id()
    }
    fn trace_id(&self) -> Option<&[u8]> {
        Some(self.txn?.trace.as_ref()?.trace_hex())
    }
    fn span_id(&self) -> Option<&[u8]> {
        Some(self.txn?.trace.as_ref()?.span_hex())
    }
    fn capture_req(&self, idx: usize) -> Option<Cow<'_, [u8]>> {
        self.txn?.captured(false, idx)
    }
    fn src(&self) -> Option<SocketAddr> {
        self.conn.peer.inet()
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.conn.local?.inet()
    }
    fn ssl_fc(&self) -> bool {
        self.conn.tls.is_some()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.conn.sni()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.conn.alpn()
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.conn.client_cert()
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.conn.own_cert()
    }
    fn front_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        Some((self.conn.peer.inet()?, self.conn.local?.inet()?))
    }
    fn front_conn(&self) -> Option<FrontConn> {
        Some(self.conn.front(self.speaks))
    }
    fn request_number(&self) -> Option<u64> {
        Some(self.came.number)
    }
    fn timers(&self) -> Option<Timers> {
        Some(self.came.timers(&Stages::default(), uniproxy_rt::now()))
    }
    fn tls_session(&self) -> Option<TlsSession> {
        self.conn.session()
    }
    fn method(&self) -> Option<&[u8]> {
        Some(method_bytes(&self.req.method))
    }
    fn url(&self) -> Option<&[u8]> {
        Some(self.req.target)
    }
    fn http_version(&self) -> Option<&[u8]> {
        Some(match (self.speaks, self.req.version) {
            (Speaks::Http2, _) => b"2.0",
            (Speaks::Http3, _) => b"3.0",
            (Speaks::Http1, Version::Http10) => b"1.0",
            (Speaks::Http1, Version::Http11) => b"1.1",
        })
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.place.counter(name, arg)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        if which == Fact::AsProxy {
            return Some(Sample::Bool(self.place.as_proxy));
        }
        self.conn.fact(which).or_else(|| self.known(None).fact(which))
    }
    fn undecided(&self) -> bool {
        self.auth.is_some_and(|a| a.pending.borrow().is_some())
    }

    fn http_auth(&self, userlist: &str) -> Option<&str> {
        self.auth?.user(userlist)
    }
    fn stick_tables(&self) -> Option<&dyn uniproxy_acl::ctx::StickTables> {
        self.txn.map(|t| &t.stick as &dyn uniproxy_acl::ctx::StickTables)
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        match self.txn {
            Some(txn) => txn.var(name),
            // Nothing has been set for this request, but those of the process are there.
            None => uniproxy_rules::vars::process_value(name),
        }
    }
    fn spoe_disabled(&self, engine: &str) -> bool {
        self.txn.is_some_and(|t| t.spoe_disabled(engine))
    }
    fn spoe_total_ms(&self, engine: &str) -> u64 {
        self.txn.map_or(0, |t| t.spoe_total_ms(engine))
    }
    fn spoe_session_done(&self, engine: &str) -> bool {
        self.txn.is_some_and(|t| t.spoe_session_done(engine))
    }
    fn http_auth_groups(&self, userlist: &str, f: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let Some(a) = self.auth else { return false };
        let Some(user) = a.user(userlist) else { return false };
        a.lists.get(userlist).is_some_and(|l| l.groups_of(user).any(|g| f(g.as_bytes())))
    }
    fn req_header_count(&self) -> usize {
        self.req.headers.len()
    }
    fn req_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        self.req.headers.get(i).map(|h| (h.name, h.value))
    }
}

/// A response as seen by `http-response` rules: the request is still visible (`req.*`,
/// `src`, `path`, ...), plus the status and response headers.
pub(crate) struct ResCtx<'a> {
    pub req: ReqCtx<'a>,
    pub status: u16,
    pub headers: &'a [Header<'a>],
    /// The beginning of the body, for sites whose rules look at it.
    pub body: Option<&'a [u8]>,
    pub ex: &'a Exchange,
    /// The backend that answered; `None` for responses the proxy made itself.
    pub backend: Option<BackendView<'a>>,
}

impl Ctx for ResCtx<'_> {
    fn res_body(&self) -> Option<&[u8]> {
        self.body
    }
    fn debug_event(&self, prefix: &str, sample: &[u8]) {
        self.req.debug_event(prefix, sample);
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.req.counter(name, arg)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        if which == Fact::AsProxy {
            return self.req.fact(which);
        }
        self.backend
            .as_ref()
            .and_then(|b| b.fact(which))
            .or_else(|| self.req.conn.fact(which))
            .or_else(|| self.req.known(Some(self.ex)).fact(which))
    }
    fn stick_tables(&self) -> Option<&dyn uniproxy_acl::ctx::StickTables> {
        self.req.stick_tables()
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        self.req.var(name)
    }
    fn spoe_disabled(&self, engine: &str) -> bool {
        self.req.spoe_disabled(engine)
    }
    fn spoe_total_ms(&self, engine: &str) -> u64 {
        self.req.spoe_total_ms(engine)
    }
    fn spoe_session_done(&self, engine: &str) -> bool {
        self.req.spoe_session_done(engine)
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.req.unique_id()
    }
    fn trace_id(&self) -> Option<&[u8]> {
        self.req.trace_id()
    }
    fn span_id(&self) -> Option<&[u8]> {
        self.req.span_id()
    }
    fn capture_req(&self, idx: usize) -> Option<Cow<'_, [u8]>> {
        self.req.capture_req(idx)
    }
    fn capture_res(&self, idx: usize) -> Option<Cow<'_, [u8]>> {
        self.req.txn?.captured(true, idx)
    }
    fn front_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.req.front_addrs()
    }
    fn front_conn(&self) -> Option<FrontConn> {
        self.req.front_conn()
    }
    fn request_number(&self) -> Option<u64> {
        self.req.request_number()
    }
    fn timers(&self) -> Option<Timers> {
        Some(self.req.came.timers(&self.ex.stages, uniproxy_rt::now()))
    }
    fn tls_session(&self) -> Option<TlsSession> {
        self.req.tls_session()
    }
    fn backend_conn(&self) -> Option<BackConn> {
        self.backend.as_ref().map(|b| b.conn)
    }
    fn backend_alpn(&self) -> Option<&[u8]> {
        self.backend.as_ref().and_then(|b| b.alpn)
    }
    fn src(&self) -> Option<SocketAddr> {
        self.req.src()
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.req.dst()
    }
    fn ssl_fc(&self) -> bool {
        self.req.ssl_fc()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.req.ssl_sni()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.req.alpn()
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.req.ssl_client_cert()
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.req.ssl_front_cert()
    }
    fn method(&self) -> Option<&[u8]> {
        self.req.method()
    }
    fn url(&self) -> Option<&[u8]> {
        self.req.url()
    }
    fn http_version(&self) -> Option<&[u8]> {
        self.req.http_version()
    }
    fn req_header_count(&self) -> usize {
        self.req.req_header_count()
    }
    fn req_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        self.req.req_header(i)
    }
    fn status(&self) -> Option<u16> {
        // (Without an answer the rules are about the connection to a server, and the request on it.)
        (self.status != 0).then_some(self.status)
    }
    fn res_header_count(&self) -> usize {
        self.headers.len()
    }
    fn res_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        self.headers.get(i).map(|h| (h.name, h.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniproxy_acl::cond::AclSet;
    use uniproxy_acl::conv::Scratch;
    use uniproxy_h1::{Limits, Status, parse_request};

    fn worker() -> crate::Worker {
        let config = uniproxy_config::from_yaml("sites: { a.test: { to: [\"127.0.0.1:1\"] } }", "test.yaml").unwrap();
        let address = |_: &uniproxy_config::model::Address| Ok(SocketAddr::from(([127, 0, 0, 1], 1)));
        let svc = crate::HttpService::build(&config, crate::HttpOptions::default(), address).unwrap();
        crate::Worker::new(std::sync::Arc::new(svc), 0, None)
    }

    fn with_req<R>(raw: &[u8], tls: Option<&ClientTls>, f: impl FnOnce(&ReqCtx<'_>) -> R) -> R {
        let mut hs = [Header::default(); 16];
        let Ok(Status::Complete { value: req, .. }) = parse_request(raw, &Limits::default(), &mut hs) else { panic!() };
        let ctx = ReqCtx {
            came: Arrival::now(),
            body: None,
            conn: ConnInfo {
                peer: "10.1.2.3:5555".parse().unwrap(),
                local: Some("192.0.2.10:443".parse().unwrap()),
                tls,
                announced: None,
                session: &Session::unlisted("10.1.2.3:5555".parse().unwrap()),
            },
            req: &req,
            auth: None,
            speaks: Speaks::Http1,
            place: Place { w: &worker(), front: crate::frontend::FrontId::HTTPS, site: None, route: None, as_proxy: false },
            txn: None,
        };
        f(&ctx)
    }

    fn holds(ctx: &dyn Ctx, cond: &str) -> bool {
        AclSet::new().condition(cond).unwrap().eval(ctx, &mut Scratch::default())
    }

    #[test]
    fn acls_see_the_parsed_request() {
        let tls = ClientTls { sni: Some("a.test".to_string()), ..ClientTls::default() };
        with_req(b"POST /admin/x?y=1 HTTP/1.1\r\nHost: a.test\r\nX-Tag: a, b\r\n\r\n", Some(&tls), |c| {
            assert!(holds(c, "{ src 10.0.0.0/8 }"));
            assert!(holds(c, "{ dst_port 443 }"));
            assert!(holds(c, "{ path_beg /admin }"));
            assert!(holds(c, "{ method POST }"));
            assert!(holds(c, "{ hdr(x-tag) b }"));
            assert!(holds(c, "{ ssl_fc }"));
            assert!(holds(c, "{ ssl_fc_sni a.test }"));
            assert!(holds(c, "{ url_param(y) 1 }"));
            assert!(!holds(c, "{ path_beg /public }"));
        });
    }

    #[test]
    fn plain_http_is_not_ssl() {
        with_req(b"GET / HTTP/1.0\r\n\r\n", None, |c| {
            assert!(holds(c, "!{ ssl_fc }"));
            assert!(holds(c, "{ req.ver 1.0 }"));
        });
    }
}
