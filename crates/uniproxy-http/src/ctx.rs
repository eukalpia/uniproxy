//! What ACLs and rules see of a request or response (`uniproxy_acl::ctx::Ctx`), built over
//! the already-parsed head without copying it.

use std::borrow::Cow;
use std::net::SocketAddr;

use uniproxy_acl::ctx::{BackConn, Ctx, FrontConn, Timers, TlsSession};
use uniproxy_acl::sample::Sample;
use uniproxy_h1::{Header, Request, Version};

use crate::head::method_bytes;
use crate::timeline::{Arrival, Stages};

/// Connection facts that do not change between requests.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnInfo<'a> {
    pub peer: SocketAddr,
    pub local: Option<SocketAddr>,
    /// `Some(sni)` on TLS connections (the SNI itself may be absent).
    pub tls: Option<&'a Option<String>>,
    pub alpn: Option<&'a [u8]>,
    /// Verified client certificate (DER), with mutual TLS.
    pub client_cert: Option<&'a [u8]>,
    /// The negotiated TLS session (`ssl_fc_protocol`, ...); `None` on plain connections.
    pub session: Option<TlsSession>,
    /// The certificate that the client was shown (DER).
    pub own_cert: Option<&'a [u8]>,
    /// A PROXY header came first.
    pub announced: bool,
}

impl<'a> ConnInfo<'a> {
    pub fn sni(&self) -> Option<&'a [u8]> {
        self.tls?.as_deref().map(str::as_bytes)
    }

    pub fn front(&self, h2: bool) -> FrontConn {
        FrontConn {
            http_major: if h2 { 2 } else { 1 },
            received_proxy: self.announced,
            // HTTP/2 negotiates its limit with the client, which is not kept.
            streams_limit: (!h2).then_some(1),
        }
    }
}

/// The TLS session of a completed handshake, as the rules see it.
pub(crate) fn session_of(n: uniproxy_tls::Negotiated) -> TlsSession {
    TlsSession { protocol: n.protocol, cipher: n.cipher, key_bits: n.key_bits, resumed: n.resumed, curve: n.curve }
}

/// The backend connection that answered a response, for `http-response` rules.
pub(crate) struct BackendView<'a> {
    pub conn: BackConn,
    /// The ALPN protocol the backend selected, on TLS connections.
    pub alpn: Option<&'a [u8]>,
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
    pub pending: std::cell::RefCell<Option<String>>,
}

impl AuthCtx<'_> {
    fn user(&self, list: &str) -> Option<&str> {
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
    /// The request arrived over HTTP/2 (`req.ver` is then `2.0`).
    pub h2: bool,
    pub counters: Counters<'a>,
    /// What is kept of the request: its id, captures, tracked stick-table entries, variables.
    pub txn: Option<&'a crate::txn::Txn>,
    /// The beginning of the request body, for sites whose rules look at it.
    pub body: Option<&'a [u8]>,
}

/// Live state behind the counter fetches (7.3.2): `fe_conn`, `be_conn`, `nbsrv`, ...
#[derive(Clone, Copy, Default)]
pub(crate) struct Counters<'a> {
    pub thread: usize,
    /// The frontend that the client came through.
    pub gate: Option<&'a uniproxy_core::gate::Gate>,
    /// The backend of the route, once one is chosen (route rules, response rules).
    pub pool: Option<&'a uniproxy_core::lb::Pool>,
}

impl Counters<'_> {
    pub fn get(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        let pool = self.pool;
        let up = |p: &uniproxy_core::lb::Pool| p.servers().iter().filter(|s| s.is_up()).count() as i64;
        let server = |p: &'_ uniproxy_core::lb::Pool| {
            // `srv_*("<addr>")`: our servers are named as in the configuration.
            let a = arg?;
            p.servers().iter().find(|s| s.name() == a || s.addr().to_string() == a).cloned()
        };
        // Backend-wide counters take no argument here: there are no backend names yet.
        let bare = || arg.is_none();
        Some(match name {
            "fe_conn" | "dst_conn" if arg.is_none() => self.gate?.open() as i64,
            "act_conn" => self.gate?.global().open() as i64,
            "thread" => self.thread as i64,
            "be_conn" if bare() => pool?.servers().iter().map(|s| i64::from(s.active())).sum(),
            "nbsrv" if bare() => up(pool?),
            "queue" if bare() => pool?.queued() as i64,
            "avg_queue" if bare() => {
                let p = pool?;
                let n = up(p);
                if n == 0 { 0 } else { p.queued() as i64 / n }
            }
            "be_conn_free" | "connslots" if bare() => {
                let p = pool?;
                let mut free = 0i64;
                for s in p.servers().iter().filter(|s| s.usable() && !s.backup) {
                    if s.max_connections() == 0 {
                        return Some(-1); // an unlimited server: HAProxy reports -1
                    }
                    free += i64::from(s.max_connections().saturating_sub(s.active()));
                }
                free
            }
            "srv_conn" => i64::from(server(pool?)?.active()),
            "srv_conn_free" => {
                let s = server(pool?)?;
                if s.max_connections() == 0 { -1 } else { i64::from(s.max_connections().saturating_sub(s.active())) }
            }
            _ => return None,
        })
    }
}

impl Ctx for ReqCtx<'_> {
    fn req_body(&self) -> Option<&[u8]> {
        self.body
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.txn?.id()
    }
    fn capture_req(&self, idx: usize) -> Option<Cow<'_, [u8]>> {
        self.txn?.captured(false, idx)
    }
    fn src(&self) -> Option<SocketAddr> {
        Some(self.conn.peer)
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.conn.local
    }
    fn ssl_fc(&self) -> bool {
        self.conn.tls.is_some()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.conn.sni()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.conn.alpn
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.conn.client_cert
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.conn.own_cert
    }
    fn front_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        Some((self.conn.peer, self.conn.local?))
    }
    fn front_conn(&self) -> Option<FrontConn> {
        Some(self.conn.front(self.h2))
    }
    fn request_number(&self) -> Option<u64> {
        Some(self.came.number)
    }
    fn timers(&self) -> Option<Timers> {
        Some(self.came.timers(&Stages::default(), uniproxy_rt::now()))
    }
    fn tls_session(&self) -> Option<TlsSession> {
        self.conn.session
    }
    fn method(&self) -> Option<&[u8]> {
        Some(method_bytes(&self.req.method))
    }
    fn url(&self) -> Option<&[u8]> {
        Some(self.req.target)
    }
    fn http_version(&self) -> Option<&[u8]> {
        if self.h2 {
            return Some(b"2.0");
        }
        Some(match self.req.version {
            Version::Http10 => b"1.0",
            Version::Http11 => b"1.1",
        })
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.counters.get(name, arg)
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
        self.txn?.var(name)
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
    pub stages: Stages,
    /// The backend that answered; `None` for responses the proxy made itself.
    pub backend: Option<BackendView<'a>>,
}

impl Ctx for ResCtx<'_> {
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.req.counter(name, arg)
    }
    fn stick_tables(&self) -> Option<&dyn uniproxy_acl::ctx::StickTables> {
        self.req.stick_tables()
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        self.req.var(name)
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.req.unique_id()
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
        Some(self.req.came.timers(&self.stages, uniproxy_rt::now()))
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
        Some(self.status)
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

    fn with_req<R>(raw: &[u8], tls: Option<&Option<String>>, f: impl FnOnce(&ReqCtx<'_>) -> R) -> R {
        let mut hs = [Header::default(); 16];
        let Ok(Status::Complete { value: req, .. }) = parse_request(raw, &Limits::default(), &mut hs) else { panic!() };
        let ctx = ReqCtx {
            came: Arrival::now(),
            body: None,
            conn: ConnInfo {
                peer: "10.1.2.3:5555".parse().unwrap(),
                local: Some("192.0.2.10:443".parse().unwrap()),
                tls,
                alpn: None,
                client_cert: None,
                session: None,
                own_cert: None,
                announced: false,
            },
            req: &req,
            auth: None,
            h2: false,
            counters: Counters::default(),
            txn: None,
        };
        f(&ctx)
    }

    fn holds(ctx: &dyn Ctx, cond: &str) -> bool {
        AclSet::new().condition(cond).unwrap().eval(ctx, &mut Scratch::default())
    }

    #[test]
    fn acls_see_the_parsed_request() {
        let sni = Some("a.test".to_string());
        with_req(b"POST /admin/x?y=1 HTTP/1.1\r\nHost: a.test\r\nX-Tag: a, b\r\n\r\n", Some(&sni), |c| {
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
