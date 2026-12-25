use crate::Algo;

/// Media types that are never compressed, whatever the policy says. Images, video and audio
/// are already entropy-coded, and the archive and font formats are compressed containers.
/// `image/svg+xml` is text and is handled as an exception in `content_type_allowed`.
const NEVER_COMPRESSED_PREFIXES: [&str; 3] = ["image/", "video/", "audio/"];
const NEVER_COMPRESSED_TYPES: [&str; 11] = [
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-bzip2",
    "application/x-xz",
    "application/zstd",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "font/woff",
    "font/woff2",
    "application/font-woff2",
];

/// Used when `Policy::content_types` is empty.
const DEFAULT_CONTENT_TYPES: [&str; 7] = [
    "text/*",
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "application/xml",
    "application/wasm",
    "image/svg+xml",
];

/// Config-time compression policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Algorithms in server preference order. Ties on client q-values go to the earlier one.
    pub algorithms: Vec<Algo>,
    /// Allowed media types: `type/subtype`, `type/*` or `*/*`. Empty means the default list
    /// (`text/*`, `application/json`, `application/javascript`, `application/xml`,
    /// `application/wasm`, `image/svg+xml`). The never-compressed list still applies.
    pub content_types: Vec<String>,
    /// Bodies with a known length below this are not compressed. Chunked bodies of unknown
    /// length are always eligible.
    pub min_size: u64,
    /// Compresses the bodies of requests for the servers, with this one: they are said to take it.
    pub requests: Option<Algo>,
    /// Compression level. `None` means the algorithm default. Clamped to the algorithm range.
    pub level: Option<u32>,
    /// Strip `Accept-Encoding` from the request sent to the backend, so that the backend does
    /// not compress and the proxy is the only place compression happens.
    pub offload: bool,
    /// Allow `text/event-stream`. Off by default: SSE needs each event flushed promptly, and
    /// a compressor holds data back.
    pub compress_event_stream: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            algorithms: vec![Algo::Brotli, Algo::Gzip],
            content_types: Vec::new(),
            min_size: 1024,
            requests: None,
            level: None,
            offload: false,
            compress_event_stream: false,
        }
    }
}

impl Policy {
    /// Whether a `Content-Type` value may be compressed under this policy. Parameters
    /// (`; charset=...`) are ignored and the match is case-insensitive.
    pub fn content_type_allowed(&self, value: &[u8]) -> bool {
        let Some(essence) = media_type_essence(value) else {
            return false;
        };
        if essence == b"text/event-stream" && !self.compress_event_stream {
            return false;
        }
        if essence.starts_with(b"multipart/") {
            return false;
        }
        let hard_denied = (NEVER_COMPRESSED_PREFIXES
            .iter()
            .any(|p| essence.starts_with(p.as_bytes()))
            || NEVER_COMPRESSED_TYPES
                .iter()
                .any(|t| essence == t.as_bytes()))
            && essence != b"image/svg+xml";
        if hard_denied {
            return false;
        }
        if self.content_types.is_empty() {
            DEFAULT_CONTENT_TYPES
                .iter()
                .any(|p| pattern_matches(p.as_bytes(), &essence))
        } else {
            self.content_types
                .iter()
                .any(|p| pattern_matches(p.to_ascii_lowercase().as_bytes(), &essence))
        }
    }
}

/// `type/subtype` in lower case without parameters, or `None` when the value is not a
/// well-formed media type.
fn media_type_essence(value: &[u8]) -> Option<Vec<u8>> {
    let base = value.split(|&b| b == b';').next()?;
    let base = trim_ows(base);
    let slash = base.iter().position(|&b| b == b'/')?;
    let (ty, sub) = (&base[..slash], &base[slash + 1..]);
    if ty.is_empty() || sub.is_empty() || !ty.iter().chain(sub).all(|&b| is_tchar(b)) {
        return None;
    }
    Some(base.to_ascii_lowercase())
}

fn pattern_matches(pattern: &[u8], essence: &[u8]) -> bool {
    if pattern == b"*/*" {
        return true;
    }
    match pattern.strip_suffix(b"/*") {
        Some(ty) => {
            essence.len() > ty.len() && essence.starts_with(ty) && essence[ty.len()] == b'/'
        }
        None => pattern == essence,
    }
}

pub(crate) fn trim_ows(s: &[u8]) -> &[u8] {
    let start = s
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |i| i + 1);
    &s[start..end]
}

/// RFC 9110 `tchar`.
pub(crate) fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}
