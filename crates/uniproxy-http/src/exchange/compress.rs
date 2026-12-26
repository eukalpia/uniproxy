//! Whether and how a body gets another coding on its way.

use std::sync::Arc;

use uniproxy_compress::{Algo, Decoder, EncodeError, Opening, Policy, Verdict, tells_of_the_coding};
use uniproxy_core::gate::Global;
use uniproxy_h1::{BodyKind, Header, Method, Request, Response, Version};
use uniproxy_rt::overload;

use super::Owned;
use super::recode::{Bounds, Change, Recoded, Recoder};
use crate::frontend::FrontId;
use crate::service::{HttpService, ProxyRoute};

/// Bodies being compressed right now in the process (each holds a few hundred KiB).
static ENCODERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A body being compressed: its encoder, and a slot in the process-wide limit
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

/// An encoder, if the limits of the process let one more body be compressed now.
fn encoder(svc: &HttpService, policy: &Policy, algo: Algo) -> Option<Coding> {
    use std::sync::atomic::Ordering::AcqRel;
    if !is_affordable(svc) {
        return None;
    }
    if ENCODERS.fetch_add(1, AcqRel) >= svc.opts.max_compressions as usize {
        ENCODERS.fetch_sub(1, AcqRel);
        return None;
    }
    let level = policy.level.map_or(algo.default_level(), |l| algo.clamp_level(l));
    Some(Coding { encoder: uniproxy_compress::Encoder::new(algo, level), global: svc.gate(FrontId::HTTP).global().clone() })
}

/// Which bodies of a route are opened (`decompress`).
pub(crate) struct Openings {
    pub request: Option<Opening>,
    pub response: Option<Opening>,
    /// The codings that servers may use, as a value of `Accept-Encoding`.
    pub offer: Vec<u8>,
}

/// What of a request is another one for the server than the client has sent.
#[derive(Default)]
pub(crate) struct Onward<'a> {
    pub headers: Option<Vec<Header<'a>>>,
    pub body: Option<Box<Recoded>>,
}

/// `Err`: the body cannot be opened, and nothing else may pass. No more than `most` bytes may come of it.
pub(crate) fn for_server<'a>(svc: &HttpService, route: &'a ProxyRoute, req: &Request<'_, 'a>, body: BodyKind, most: Option<u64>) -> Result<Onward<'a>, ()> {
    let mut onward = request_recoding(svc, route, req.headers, body, most)?;
    let compress = route.compress.as_deref().filter(|c| c.offload);
    if compress.is_some_and(|c| takes_one_of(c, req)) {
        let headers = onward.headers.get_or_insert_with(|| req.headers.to_vec());
        headers.retain(|h| !h.name.eq_ignore_ascii_case(b"accept-encoding"));
    }
    if route.replace.is_some() || route.ssi.is_some() {
        // Its answers have to be read here.
        let headers = onward.headers.get_or_insert_with(|| req.headers.to_vec());
        headers.retain(|h| !h.name.eq_ignore_ascii_case(b"accept-encoding"));
        if route.ssi.is_some() && asks_for_parts(headers) {
            // They would come in an envelope that does not say in its head what they are parts of.
            headers.retain(|h| !(h.name.eq_ignore_ascii_case(b"range") || h.name.eq_ignore_ascii_case(b"if-range")));
        }
        if route.openings.as_deref().is_none_or(|o| o.response.is_none()) {
            headers.push(Header { name: b"accept-encoding", value: b"identity" });
        }
    }
    if let Some(openings) = route.openings.as_deref()
        && let Some(responses) = &openings.response
    {
        let headers = onward.headers.get_or_insert_with(|| req.headers.to_vec());
        if responses.always {
            // Part of a compressed body cannot be opened: the whole one is asked for.
            const ITS_OWN: [&[u8]; 3] = [b"accept-encoding", b"range", b"if-range"];
            headers.retain(|h| !ITS_OWN.iter().any(|n| h.name.eq_ignore_ascii_case(n)));
        }
        headers.push(Header { name: b"accept-encoding", value: &openings.offer });
    }
    Ok(onward)
}

/// Whether more than one part of an answer is asked for.
fn asks_for_parts(headers: &[Header<'_>]) -> bool {
    let mut ranges = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"range"));
    ranges.next().is_some_and(|first| first.value.contains(&b',')) || ranges.next().is_some()
}

/// Whether the client takes a coding that `policy` compresses with.
fn takes_one_of(policy: &Policy, req: &Request<'_, '_>) -> bool {
    let headers: Vec<_> = req.headers.iter().map(|h| uniproxy_compress::Header::new(h.name, h.value)).collect();
    let req = uniproxy_compress::RequestHead { head: req.method == Method::Head, http11: req.version == Version::Http11, headers: &headers };
    uniproxy_compress::should_strip_accept_encoding(policy, &req)
}

/// What becomes of the body of a response that the server has compressed, and the headers without what they
/// say of that. `None`: it goes on as it is. `Err`: it must not.
pub(crate) fn opened_response(svc: &HttpService, route: &ProxyRoute, resp: &Response<'_, '_>, body: BodyKind, asked_head: bool) -> Result<Option<(Recoder, Owned)>, ()> {
    let own = route.openings.as_deref().and_then(|o| o.response.as_ref());
    let of_replace = || Some(&route.replace.as_deref().filter(|r| r.takes(resp))?.opening);
    let of_ssi = || Some(&route.ssi.as_deref().filter(|s| s.takes(resp))?.opening);
    let Some(opening) = own.or_else(of_replace).or_else(of_ssi) else { return Ok(None) };
    // (A 304 tells of the body that a cache has.)
    if body == BodyKind::None && !(asked_head && resp.status != 304) {
        return Ok(None);
    }
    let seen: Vec<_> = resp.headers.iter().map(|h| uniproxy_compress::Header::new(h.name, h.value)).collect();
    let algo = match opening.of(&seen) {
        Verdict::Open(algo) if resp.status != 206 => algo,
        Verdict::Leave => return Ok(None),
        Verdict::Open(_) if !opening.always => return Ok(None),
        _ if asked_head => return Ok(None),
        _ => return Err(()),
    };
    let Some(decoder) = Decoder::new(algo) else { return Ok(None) };
    let mut headers = Owned::new();
    for h in resp.headers.iter().filter(|h| !tells_of_the_coding(h.name)) {
        let value = match h.name {
            // The bytes are others now.
            name if name.eq_ignore_ascii_case(b"etag") && h.value.first() == Some(&b'"') => [b"W/", h.value].concat(),
            name if name.eq_ignore_ascii_case(b"vary") => {
                let others = h.value.split(|&b| b == b',').map(<[u8]>::trim_ascii).filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case(b"accept-encoding"));
                others.collect::<Vec<_>>().join(&b", "[..])
            }
            name if name.eq_ignore_ascii_case(b"accept-ranges") => continue,
            _ => h.value.to_vec(),
        };
        if !(value.is_empty() && h.name.eq_ignore_ascii_case(b"vary")) {
            headers.push((h.name.to_vec(), value));
        }
    }
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(b"transfer-encoding")) {
        headers.push((b"transfer-encoding".to_vec(), b"chunked".to_vec()));
    }
    let bounds = Bounds { most: None, ratio: opening.ratio };
    Ok(Some((Recoder::new(body, Change::Open(decoder), bounds, svc.limits), headers)))
}

/// The body of a request in another coding, if its server gets it so, with the headers that say it.
fn request_recoding<'a>(svc: &HttpService, route: &ProxyRoute, headers: &[Header<'a>], body: BodyKind, most: Option<u64>) -> Result<Onward<'a>, ()> {
    if body == BodyKind::None || (route.openings.is_none() && route.compress.as_ref().is_none_or(|c| c.requests.is_none())) {
        return Ok(Onward::default());
    }
    let seen: Vec<_> = headers.iter().map(|h| uniproxy_compress::Header::new(h.name, h.value)).collect();
    let opening = route.openings.as_deref().and_then(|o| o.request.as_ref());
    let (change, coding, ratio) = match opening.map_or(Verdict::Leave, |o| o.of(&seen)) {
        Verdict::Refuse => return Err(()),
        Verdict::Open(algo) => (Decoder::new(algo).map(Change::Open), None, opening.and_then(|o| o.ratio)),
        Verdict::Leave => {
            let length = if let BodyKind::Length(n) = body { Some(n) } else { None };
            let Some((policy, algo)) = route.compress.as_deref().and_then(|p| Some((p, p.for_request(&seen, length)?))) else { return Ok(Onward::default()) };
            (encoder(svc, policy, algo).map(Change::Pack), Some(algo.token()), None)
        }
    };
    let Some(change) = change else { return Ok(Onward::default()) };
    let mut headers: Vec<Header<'a>> = headers.iter().filter(|h| !tells_of_the_coding(h.name)).copied().collect();
    headers.extend(coding.map(|token| Header { name: b"content-encoding", value: token.as_bytes() }));
    // (What is packed was counted when it came, and may be a little larger than that.)
    let bounds = Bounds { most: most.filter(|_| coding.is_none()), ratio };
    let recoder = Recoder::new(body, change, bounds, svc.limits);
    Ok(Onward { body: Some(Box::new(Recoded::new(recoder))), headers: Some(headers) })
}

/// Whether the limits let one more body be compressed now.
fn is_affordable(svc: &HttpService) -> bool {
    let busy = 100 - overload::idle_here();
    busy <= svc.opts.max_compression_cpu && svc.gate(FrontId::HTTP).global().may_compress()
}

impl Drop for Coding {
    fn drop(&mut self) {
        ENCODERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Request facts compression needs at response time (captured only for routes that compress).
pub(crate) struct CompressReq {
    accept: Vec<Vec<u8>>,
    /// `User-Agent`, of the old browsers only: some of them take what they cannot read.
    old_browser: Option<Vec<u8>>,
    head: bool,
    http11: bool,
}

impl CompressReq {
    pub(crate) fn of(req: &Request<'_, '_>) -> CompressReq {
        CompressReq {
            accept: req.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"accept-encoding")).map(|h| h.value.to_vec()).collect(),
            old_browser: req.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"user-agent")).filter(|h| h.value.starts_with(b"Mozilla/4")).map(|h| h.value.to_vec()),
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
    if matches!(body, BodyKind::None | BodyKind::Length(0)) {
        return None;
    }
    let agent = req.old_browser.iter().map(|v| CHeader::new(b"user-agent", v));
    let rh: Vec<CHeader<'_>> = req.accept.iter().map(|v| CHeader::new(b"accept-encoding", v)).chain(agent).collect();
    let sh: Vec<CHeader<'_>> = resp.headers.iter().map(|h| CHeader::new(h.name, h.value)).collect();
    let algo = uniproxy_compress::negotiate(
        policy,
        &RequestHead { head: req.head, http11: req.http11, headers: &rh },
        &ResponseHead { status: resp.status, http11: resp.version == Version::Http11, headers: &sh },
    )?;
    let coding = encoder(svc, policy, algo)?;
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
    Some((coding, headers))
}
