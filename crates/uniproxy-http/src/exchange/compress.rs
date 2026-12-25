//! Whether and how a response is compressed on its way to the client.

use std::sync::Arc;

use uniproxy_compress::EncodeError;
use uniproxy_core::gate::Global;
use uniproxy_h1::{BodyKind, Method, Request, Response, Version};
use uniproxy_rt::overload;

use super::Owned;
use crate::service::HttpService;

/// Responses being compressed right now in the process (each holds a few hundred KiB).
static ENCODERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A response being compressed: its encoder, and a slot in the process-wide limit
/// (`limits.max_compressions`), released on drop.
pub(crate) struct Coding {
    encoder: uniproxy_compress::Encoder,
    /// Counts what is compressed, for `limits.max_compression_rate`.
    global: Arc<Global>,
}

impl Coding {
    /// `Content-Encoding`
    pub fn token(&self) -> &'static str {
        self.encoder.algo().token()
    }

    pub fn encode(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.global.compressed(data.len());
        self.encoder.encode(data, out)
    }

    pub fn flush(&mut self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.encoder.flush(out)
    }

    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.encoder.finish(out)
    }
}

/// Whether the limits let one more response be compressed now.
fn is_affordable(svc: &HttpService) -> bool {
    let busy = 100 - overload::idle_here();
    busy <= svc.opts.max_compression_cpu && svc.gate(false).global().may_compress()
}

impl Drop for Coding {
    fn drop(&mut self) {
        ENCODERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Request facts compression needs at response time (captured only for routes that compress).
pub(crate) struct CompressReq {
    accept: Vec<Vec<u8>>,
    head: bool,
    http11: bool,
}

impl CompressReq {
    pub(crate) fn of(req: &Request<'_, '_>) -> CompressReq {
        CompressReq {
            accept: req.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"accept-encoding")).map(|h| h.value.to_vec()).collect(),
            head: req.method == Method::Head,
            http11: req.version == Version::Http11,
        }
    }
}

/// Whether a client that takes a coding of `policy` gets this response compressed.
pub(crate) fn may_compress(policy: &uniproxy_compress::Policy, resp: &Response<'_, '_>) -> bool {
    use uniproxy_compress::{Header as CHeader, ResponseHead};
    let headers: Vec<CHeader<'_>> = resp.headers.iter().map(|h| CHeader::new(h.name, h.value)).collect();
    uniproxy_compress::is_eligible(policy, &ResponseHead { status: resp.status, http11: resp.version == Version::Http11, headers: &headers })
}

/// Decides whether to compress this response: the encoder and the edited header list, or `None`
/// to send it as it is. Over a limit of the process the response goes uncompressed rather than
/// waiting or failing.
pub(crate) fn compression(
    svc: &HttpService,
    policy: &uniproxy_compress::Policy,
    req: &CompressReq,
    resp: &Response<'_, '_>,
    body: BodyKind,
) -> Option<(Coding, Owned)> {
    use uniproxy_compress::{Header as CHeader, RequestHead, ResponseHead};
    if matches!(body, BodyKind::None | BodyKind::Length(0)) || !is_affordable(svc) {
        return None;
    }
    let rh: Vec<CHeader<'_>> = req.accept.iter().map(|v| CHeader::new(b"accept-encoding", v)).collect();
    let sh: Vec<CHeader<'_>> = resp.headers.iter().map(|h| CHeader::new(h.name, h.value)).collect();
    let algo = uniproxy_compress::negotiate(
        policy,
        &RequestHead { head: req.head, http11: req.http11, headers: &rh },
        &ResponseHead { status: resp.status, http11: resp.version == Version::Http11, headers: &sh },
    )?;
    if ENCODERS.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= svc.opts.max_compressions as usize {
        ENCODERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        return None;
    }
    let mut headers: Owned = resp.headers.iter().map(|h| (h.name.to_vec(), h.value.to_vec())).collect();
    for e in uniproxy_compress::response_header_edits(algo, &sh) {
        use uniproxy_compress::HeaderEdit;
        match e {
            HeaderEdit::Remove(n) => headers.retain(|(h, _)| !h.eq_ignore_ascii_case(n.as_bytes())),
            HeaderEdit::Set(n, v) => {
                headers.retain(|(h, _)| !h.eq_ignore_ascii_case(n.as_bytes()));
                headers.push((n.to_ascii_lowercase().into_bytes(), v));
            }
            // Framing is ours to write (response_head); only Vary is appended.
            HeaderEdit::Append(n, _) if n.eq_ignore_ascii_case("transfer-encoding") => {}
            HeaderEdit::Append(n, v) => headers.push((n.to_ascii_lowercase().into_bytes(), v.as_bytes().to_vec())),
        }
    }
    let level = policy.level.map_or(algo.default_level(), |l| algo.clamp_level(l));
    let global = svc.gate(false).global().clone();
    Some((Coding { encoder: uniproxy_compress::Encoder::new(algo, level), global }, headers))
}
