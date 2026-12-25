//! Body framing: how Content-Length and Transfer-Encoding decide the body length
//! (RFC 9112 section 6).

use crate::lex::{eq_ci, is_token, list_elements, parse_digits_u64};
use crate::{BodyKind, H1Error, Header, Method, Request, Response, Version};

/// Framing fields collected from all header fields of one message.
struct Framing {
    /// The single agreed-on `Content-Length`, when present.
    content_length: Option<u64>,
    /// Summary of the `Transfer-Encoding` fields, when present.
    transfer: Option<TransferCodings>,
}

/// What a `Transfer-Encoding` list says about the final coding.
#[derive(Clone, Copy)]
struct TransferCodings {
    /// The last coding in the combined list is `chunked`.
    last_is_chunked: bool,
    /// The list contains a coding other than `chunked`.
    has_other_coding: bool,
}

/// Reads every `Content-Length` and `Transfer-Encoding` field and checks their syntax.
///
/// Each `Content-Length` element must be `1*DIGIT` and fit in `u64`. Every element must
/// agree on the same value (CVE-2023-40225 covers the empty element). Every `Transfer-Encoding`
/// element must be a token, with `chunked` at most once. Whether the final coding is
/// `chunked` is decided by the caller.
fn scan(headers: &[Header<'_>]) -> Result<Framing, H1Error> {
    let mut content_length: Option<u64> = None;
    let mut transfer: Option<TransferCodings> = None;
    let mut seen_chunked = false;

    for header in headers {
        if eq_ci(header.name, "content-length") {
            for element in list_elements(header.value) {
                // Others keep it in a signed number.
                let value = parse_digits_u64(element).filter(|n| i64::try_from(*n).is_ok()).ok_or(H1Error::InvalidContentLength)?;
                match content_length {
                    None => content_length = Some(value),
                    Some(previous) if previous != value => {
                        return Err(H1Error::ConflictingContentLength);
                    }
                    Some(_) => {}
                }
            }
        } else if eq_ci(header.name, "transfer-encoding") {
            let codings = transfer.get_or_insert(TransferCodings {
                last_is_chunked: false,
                has_other_coding: false,
            });
            for element in list_elements(header.value) {
                if !is_token(element) {
                    // Covers empty values, empty list elements, and bytes outside tchar.
                    return Err(H1Error::InvalidTransferEncoding);
                }
                if eq_ci(element, "chunked") {
                    if seen_chunked {
                        return Err(H1Error::InvalidTransferEncoding);
                    }
                    seen_chunked = true;
                    codings.last_is_chunked = true;
                } else {
                    codings.has_other_coding = true;
                    codings.last_is_chunked = false;
                }
            }
        }
    }

    Ok(Framing {
        content_length,
        transfer,
    })
}

/// Body framing for a request.
///
/// Strict rules:
///
/// * `Content-Length` and `Transfer-Encoding` together are rejected (CL.TE and TE.CL smuggling).
/// * `Transfer-Encoding` in an HTTP/1.0 request is rejected.
/// * The last coding must be `chunked`, otherwise the body length is unknowable.
/// * Codings before `chunked` are rejected with [`H1Error::UnsupportedTransferEncoding`] (501),
///   since we cannot decode them.
///
/// Without either field the request has no body.
///
/// # Errors
///
/// Returns the [`H1Error`] for the first framing rule the request breaks.
pub fn request_body(req: &Request<'_, '_>) -> Result<BodyKind, H1Error> {
    let framing = scan(req.headers)?;
    match framing.transfer {
        Some(transfer) => {
            if framing.content_length.is_some() {
                return Err(H1Error::ContentLengthWithTransferEncoding);
            }
            if req.version == Version::Http10 {
                return Err(H1Error::TransferEncodingInHttp10);
            }
            if !transfer.last_is_chunked {
                return Err(H1Error::TransferEncodingNotChunkedFinal);
            }
            if transfer.has_other_coding {
                return Err(H1Error::UnsupportedTransferEncoding);
            }
            Ok(BodyKind::Chunked)
        }
        None => Ok(framing
            .content_length
            .map_or(BodyKind::None, BodyKind::Length)),
    }
}

/// Body framing for a response to a request with method `req_method`.
///
/// Responses to `HEAD`, 1xx, 204, 304, and a successful `CONNECT` have no body. Otherwise
/// `Transfer-Encoding: chunked` gives `Chunked`. Another coding is an error: the field ends here,
/// and the client would never hear how to read the body. `Transfer-Encoding` takes priority over
/// `Content-Length` (RFC 9112 6.3). With neither, the body is `UntilClose`.
///
/// Fields are syntax-checked even when the body is empty, so a malformed `Content-Length`
/// is an error.
///
/// # Errors
///
/// Returns the [`H1Error`] for a malformed framing field.
pub fn response_body(
    resp: &Response<'_, '_>,
    req_method: &Method<'_>,
) -> Result<BodyKind, H1Error> {
    let framing = scan(resp.headers)?;
    if has_no_body(resp.status, req_method) {
        return Ok(BodyKind::None);
    }
    if let Some(transfer) = framing.transfer {
        return match transfer {
            _ if resp.version == Version::Http10 => Err(H1Error::TransferEncodingInHttp10),
            TransferCodings { last_is_chunked: true, has_other_coding: false } => Ok(BodyKind::Chunked),
            _ => Err(H1Error::UnsupportedTransferEncoding),
        };
    }
    Ok(framing
        .content_length
        .map_or(BodyKind::UntilClose, BodyKind::Length))
}

/// RFC 9112 section 6.3, rules 1 and 2.
fn has_no_body(status: u16, req_method: &Method<'_>) -> bool {
    (100..=199).contains(&status)
        || status == 204
        || status == 304
        || *req_method == Method::Head
        || (*req_method == Method::Connect && (200..=299).contains(&status))
}
