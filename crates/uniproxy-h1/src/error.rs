//! Parse and framing errors.

use core::fmt;

/// Every way an HTTP/1.1 message can be rejected.
///
/// Each variant names exactly one rule, so a test or a log line can say which
/// rule fired. Use [`H1Error::status_code`] for the status a proxy should send
/// back to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum H1Error {
    /// A carriage return that is not followed by a line feed.
    BareCr,
    /// A line feed that is not preceded by a carriage return.
    BareLf,
    /// The head (or a trailer section) is longer than `Limits::max_head_bytes`.
    HeadTooLarge,
    /// A header line starts with SP or HTAB (obsolete line folding, RFC 9112 5.2).
    ObsFold,

    /// The request line does not have the `method SP target SP version` shape.
    MalformedRequestLine,
    /// The method is not a valid token.
    InvalidMethod,
    /// The request-target is longer than `Limits::max_target_len`.
    TargetTooLong,
    /// The request-target is not valid for its form or for the method.
    InvalidTarget,
    /// The version is anything other than `HTTP/1.0` or `HTTP/1.1`.
    VersionNotSupported,

    /// The status line does not have the `version SP status SP [reason]` shape.
    MalformedStatusLine,
    /// The status code is not three digits in the range 100 to 999.
    InvalidStatusCode,
    /// The reason phrase contains a control character other than HTAB.
    InvalidReasonPhrase,

    /// More header fields than `Limits::max_headers` or than the output slice holds.
    TooManyHeaders,
    /// A header line has no colon.
    MissingColon,
    /// Whitespace between the field name and the colon.
    WhitespaceBeforeColon,
    /// A header line whose field name is empty.
    EmptyHeaderName,
    /// A field name that contains a byte outside the `tchar` set.
    InvalidHeaderName,
    /// A field name longer than `Limits::max_header_name_len`.
    HeaderNameTooLong,
    /// A field value contains a control character (other than HTAB) or DEL.
    InvalidHeaderValue,
    /// A field value longer than `Limits::max_header_value_len`.
    HeaderValueTooLong,
    /// An HTTP/1.1 request without a `Host` header.
    MissingHost,
    /// An HTTP/1.1 request with more than one `Host` header.
    DuplicateHost,
    /// A `Host` value that is not `uri-host [":" port]` in the strict form we route on.
    InvalidHost,

    /// A `Content-Length` element that is not `1*DIGIT` or does not fit in `u64`.
    InvalidContentLength,
    /// Two `Content-Length` values that differ.
    ConflictingContentLength,
    /// A request with both `Content-Length` and `Transfer-Encoding` (request smuggling vector).
    ContentLengthWithTransferEncoding,
    /// A malformed `Transfer-Encoding` list: empty value, empty element, or repeated `chunked`.
    InvalidTransferEncoding,
    /// A request whose last transfer coding is not `chunked`.
    TransferEncodingNotChunkedFinal,
    /// A request that uses a transfer coding other than `chunked`, which we do not implement.
    UnsupportedTransferEncoding,
    /// A request with `Transfer-Encoding` sent as HTTP/1.0.
    TransferEncodingInHttp10,

    /// A chunk-size line with a non-hex byte, an empty size, or a bad prefix.
    InvalidChunkSize,
    /// A chunk size with more than 16 hex digits or that overflows `u64`.
    ChunkSizeTooLarge,
    /// The chunk extensions of one size line exceed 4096 bytes.
    ChunkExtensionTooLong,
    /// Chunk extensions that do not follow the `chunk-ext` grammar.
    InvalidChunkExtension,
    /// The bytes after chunk data are not CRLF.
    InvalidChunkTerminator,
}

impl H1Error {
    /// Status code a proxy should answer with when it rejects a request for
    /// this reason.
    ///
    /// * `414` for an over-long request-target.
    /// * `431` for an over-long head, too many fields, or an over-long field.
    /// * `501` for a transfer coding we do not implement.
    /// * `505` for an HTTP version we do not speak.
    /// * `400` for everything else.
    #[must_use]
    pub const fn status_code(self) -> u16 {
        match self {
            Self::TargetTooLong => 414,
            Self::HeadTooLarge
            | Self::TooManyHeaders
            | Self::HeaderNameTooLong
            | Self::HeaderValueTooLong => 431,
            Self::UnsupportedTransferEncoding => 501,
            Self::VersionNotSupported => 505,
            _ => 400,
        }
    }
}

impl fmt::Display for H1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::BareCr => "bare CR in message",
            Self::BareLf => "bare LF in message",
            Self::HeadTooLarge => "message head too large",
            Self::ObsFold => "obsolete line folding",
            Self::MalformedRequestLine => "malformed request line",
            Self::InvalidMethod => "invalid method",
            Self::TargetTooLong => "request-target too long",
            Self::InvalidTarget => "invalid request-target",
            Self::VersionNotSupported => "HTTP version not supported",
            Self::MalformedStatusLine => "malformed status line",
            Self::InvalidStatusCode => "invalid status code",
            Self::InvalidReasonPhrase => "invalid reason phrase",
            Self::TooManyHeaders => "too many header fields",
            Self::MissingColon => "header line without colon",
            Self::WhitespaceBeforeColon => "whitespace before colon in header",
            Self::EmptyHeaderName => "empty header field name",
            Self::InvalidHeaderName => "invalid header field name",
            Self::HeaderNameTooLong => "header field name too long",
            Self::InvalidHeaderValue => "invalid header field value",
            Self::HeaderValueTooLong => "header field value too long",
            Self::MissingHost => "missing Host header",
            Self::DuplicateHost => "duplicate Host header",
            Self::InvalidHost => "invalid Host header",
            Self::InvalidContentLength => "invalid Content-Length",
            Self::ConflictingContentLength => "conflicting Content-Length values",
            Self::ContentLengthWithTransferEncoding => {
                "Content-Length and Transfer-Encoding together"
            }
            Self::InvalidTransferEncoding => "invalid Transfer-Encoding",
            Self::TransferEncodingNotChunkedFinal => "Transfer-Encoding does not end with chunked",
            Self::UnsupportedTransferEncoding => "unsupported transfer coding",
            Self::TransferEncodingInHttp10 => "Transfer-Encoding in HTTP/1.0 request",
            Self::InvalidChunkSize => "invalid chunk size",
            Self::ChunkSizeTooLarge => "chunk size too large",
            Self::ChunkExtensionTooLong => "chunk extensions too long",
            Self::InvalidChunkExtension => "invalid chunk extension",
            Self::InvalidChunkTerminator => "chunk data not followed by CRLF",
        };
        f.write_str(text)
    }
}

impl core::error::Error for H1Error {}
