//! What ACLs and rules see of a request or response (`uniproxy_acl::ctx::Ctx`), built over
//! the already-parsed head without copying it.

use std::net::SocketAddr;

use uniproxy_acl::ctx::Ctx;
use uniproxy_h1::{Header, Request, Version};

/// Connection facts that do not change between requests.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnInfo<'a> {
    pub peer: SocketAddr,
    pub local: Option<SocketAddr>,
    /// `Some(sni)` on TLS connections (the SNI itself may be absent).
    pub tls: Option<&'a Option<String>>,
    pub alpn: Option<&'a [u8]>,
}

fn method_bytes<'b>(m: &uniproxy_h1::Method<'b>) -> &'b [u8] {
    use uniproxy_h1::Method::*;
    match m {
        Get => b"GET",
        Head => b"HEAD",
        Post => b"POST",
        Put => b"PUT",
        Delete => b"DELETE",
        Connect => b"CONNECT",
        Options => b"OPTIONS",
        Trace => b"TRACE",
        Patch => b"PATCH",
        Other(t) => t,
    }
}

/// A request as seen by `http-request` rules and ACLs.
pub(crate) struct ReqCtx<'a> {
    pub conn: ConnInfo<'a>,
    pub req: &'a Request<'a, 'a>,
}

impl Ctx for ReqCtx<'_> {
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
        self.conn.tls.and_then(|s| s.as_deref()).map(str::as_bytes)
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.conn.alpn
    }
    fn method(&self) -> Option<&[u8]> {
        Some(method_bytes(&self.req.method))
    }
    fn url(&self) -> Option<&[u8]> {
        Some(self.req.target)
    }
    fn http_version(&self) -> Option<&[u8]> {
        Some(match self.req.version {
            Version::Http10 => b"1.0",
            Version::Http11 => b"1.1",
        })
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
}

impl Ctx for ResCtx<'_> {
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
            conn: ConnInfo { peer: "10.1.2.3:5555".parse().unwrap(), local: Some("192.0.2.10:443".parse().unwrap()), tls, alpn: None },
            req: &req,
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
