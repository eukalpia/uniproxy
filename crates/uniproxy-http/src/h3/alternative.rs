//! `Alt-Svc` (RFC 7838): the answers over HTTPS tell that the same site is there over HTTP/3. A
//! browser does not look for it otherwise.

use crate::client_conn::{ClientConn, Speaks};
use crate::frontend::FrontId;
use crate::service::HttpService;

/// How long a client remembers it, in seconds. When HTTP/3 is switched off meanwhile, clients that
/// find nobody there go on with HTTPS.
const REMEMBERED: u32 = 24 * 60 * 60;

impl HttpService {
    /// Tells the clients of HTTPS that HTTP/3 is on `port`.
    pub fn with_http3(mut self, port: u16) -> Self {
        self.alt_svc = Some(format!("h3=\":{port}\"; ma={REMEMBERED}").into_bytes());
        self
    }

    /// What an answer of `site` tells this client about other ways to the site. Nothing if it asks
    /// for certificates, which it cannot over HTTP/3, or if TLS ends before us.
    pub(crate) fn alternative(&self, conn: &ClientConn, site: usize) -> Option<&[u8]> {
        let value = self.alt_svc.as_deref()?;
        (conn.front == FrontId::HTTPS && conn.speaks != Speaks::Http3 && self.client_auth[site].is_none()).then_some(value)
    }
}
