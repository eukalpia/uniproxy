//! Whether and how a response is compressed on its way to the client.

use uniproxy_h1::{BodyKind, Method, Request, Response, Version};

use super::Owned;

/// Responses being compressed right now in the process (each holds a few hundred KiB).
static ENCODERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A response being compressed: its encoder, and a slot in the process-wide limit
/// (`limits.max_compressions`), released on drop.
pub(crate) struct Coding {
    pub encoder: uniproxy_compress::Encoder,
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
    pub(crate) fn of(req: &Request<'_, '_>, h2: bool) -> CompressReq {
        CompressReq {
            accept: req.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"accept-encoding")).map(|h| h.value.to_vec()).collect(),
            head: req.method == Method::Head,
            http11: req.version == Version::Http11 || h2,
        }
    }
}

/// Decides whether to compress this response: the encoder and the edited header list, or `None`
/// to send it as it is. Over the process limit the response goes uncompressed rather than waiting
/// or failing.
pub(crate) fn compression(
    max_active: usize,
    policy: &uniproxy_compress::Policy,
    req: &CompressReq,
    resp: &Response<'_, '_>,
    body: BodyKind,
) -> Option<(Coding, Owned)> {
    use uniproxy_compress::{Header as CHeader, RequestHead, ResponseHead};
    if matches!(body, BodyKind::None) {
        return None;
    }
    let rh: Vec<CHeader<'_>> = req.accept.iter().map(|v| CHeader::new(b"accept-encoding", v)).collect();
    let sh: Vec<CHeader<'_>> = resp.headers.iter().map(|h| CHeader::new(h.name, h.value)).collect();
    let algo = uniproxy_compress::negotiate(
        policy,
        &RequestHead { head: req.head, http11: req.http11, headers: &rh },
        &ResponseHead { status: resp.status, http11: resp.version == Version::Http11, headers: &sh },
    )?;
    if ENCODERS.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= max_active {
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
    Some((Coding { encoder: uniproxy_compress::Encoder::new(algo, level) }, headers))
}
