//! HAPROXY-HELLO and AGENT-HELLO (SPOE.txt 3.2.4 and 3.2.5), and the version negotiation.
//!
//! The negotiation follows HAProxy 3.x (`spop_supported_versions` in `mux_spop.c`): the only
//! supported version is 2.0. The status codes are the ones HAProxy sends.

use std::fmt;

use crate::data::Data;
use crate::error::{Error, StatusCode};
use crate::frame::{FLAG_FIN, FrameType, encode_frame};
use crate::kv::{MAX_ITEMS, decode_kv, put_item, put_str};

/// Default max-frame-size: 16384 bytes, the HAProxy default buffer size.
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16384;
/// Smallest max-frame-size a peer may negotiate (SPOE.txt 2.2, 3.2).
pub const MIN_FRAME_SIZE: u32 = 256;
/// The version text this implementation announces in HAPROXY-HELLO.
pub const SUPPORTED_VERSION_TEXT: &str = "2.0";
/// Inclusive version ranges this implementation accepts from an agent. Same as HAProxy 3.x.
pub const SUPPORTED_VERSIONS: &[(Version, Version)] = &[(Version::new(2, 0), Version::new(2, 0))];

/// A SPOP version, `Major.Minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Major number.
    pub major: u32,
    /// Minor number (0 to 999).
    pub minor: u32,
}

impl Version {
    /// A version from its parts.
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    /// Parses `Major.Minor` as HAProxy does (`spoe_str_to_vsn`): spaces around the text are
    /// ignored, the major number must be non-zero, the minor number must be at most 999.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let text = trim_ascii(text);
        let dot = text.iter().position(|&b| b == b'.')?;
        let major = parse_digits(&text[..dot])?;
        if major == 0 {
            return None;
        }
        let minor = parse_digits(&text[dot + 1..])?;
        if minor > 999 {
            return None;
        }
        Some(Self { major, minor })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

fn trim_ascii(text: &[u8]) -> &[u8] {
    let start = text
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |p| p + 1);
    &text[start..end.max(start)]
}

fn parse_digits(text: &[u8]) -> Option<u32> {
    if text.is_empty() {
        return None;
    }
    let mut value: u32 = 0;
    for &b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(value)
}

/// Splits a comma-separated capability list. Spaces are ignored; empty items are dropped.
fn parse_capabilities(text: &[u8]) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    for item in text.split(|&b| b == b',') {
        let item = trim_ascii(item);
        if item.is_empty() {
            continue;
        }
        if out.len() == MAX_ITEMS {
            return Err(Error::Malformed("more than 256 capabilities"));
        }
        out.push(String::from_utf8_lossy(item).into_owned());
    }
    Ok(out)
}

fn as_u32(value: &Data) -> Option<u32> {
    value.as_integer().and_then(|v| u32::try_from(v).ok())
}

/// The content of an HAPROXY-HELLO frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaproxyHello {
    /// Comma-separated `Major.Minor` versions HAProxy supports, e.g. `"2.0"`.
    pub supported_versions: String,
    /// Largest frame HAProxy accepts.
    pub max_frame_size: u32,
    /// Capability tokens, e.g. `pipelining`.
    pub capabilities: Vec<String>,
    /// Set on health-check connections.
    pub healthcheck: bool,
    /// Optional engine identifier.
    pub engine_id: Option<String>,
}

/// The content of an AGENT-HELLO frame after validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHello {
    /// The version the agent speaks.
    pub version: Version,
    /// The frame size the agent will use, at most HAProxy's.
    pub max_frame_size: u32,
    /// Capability tokens.
    pub capabilities: Vec<String>,
}

/// The HAPROXY-HELLO frame (stream 0, frame 0, FIN).
pub fn haproxy_hello_frame(hello: &HaproxyHello) -> Result<Vec<u8>, Error> {
    let mut payload = Vec::new();
    put_str(
        &mut payload,
        "supported-versions",
        &hello.supported_versions,
    );
    put_item(
        &mut payload,
        "max-frame-size",
        &Data::Uint32(hello.max_frame_size),
    );
    put_str(&mut payload, "capabilities", &hello.capabilities.join(","));
    if let Some(id) = &hello.engine_id {
        put_str(&mut payload, "engine-id", id);
    }
    // HAProxy only sends healthcheck when it is true; FALSE may be omitted (SPOE.txt 3.2.4).
    if hello.healthcheck {
        put_item(&mut payload, "healthcheck", &Data::Bool(true));
    }
    encode_frame(FrameType::HaproxyHello, FLAG_FIN, 0, 0, &payload)
}

/// Decodes the payload of an HAPROXY-HELLO. The three mandatory items must be present.
pub fn decode_haproxy_hello(payload: &[u8]) -> Result<HaproxyHello, Error> {
    let mut versions = None;
    let mut max = None;
    let mut caps = None;
    let mut healthcheck = false;
    let mut engine_id = None;
    for (key, value) in decode_kv(payload)? {
        match (key.as_slice(), value) {
            (b"supported-versions", Data::String(s)) => {
                versions = Some(String::from_utf8_lossy(&s).into_owned());
            }
            (b"max-frame-size", v) => max = as_u32(&v),
            (b"capabilities", Data::String(s)) => caps = Some(parse_capabilities(&s)?),
            (b"healthcheck", Data::Bool(b)) => healthcheck = b,
            (b"engine-id", Data::String(s)) => {
                engine_id = Some(String::from_utf8_lossy(&s).into_owned());
            }
            _ => {}
        }
    }
    Ok(HaproxyHello {
        supported_versions: versions
            .ok_or(Error::Malformed("HAPROXY-HELLO lacks supported-versions"))?,
        max_frame_size: max.ok_or(Error::Malformed("HAPROXY-HELLO lacks max-frame-size"))?,
        capabilities: caps.ok_or(Error::Malformed("HAPROXY-HELLO lacks capabilities"))?,
        healthcheck,
        engine_id,
    })
}

/// The AGENT-HELLO frame (stream 0, frame 0, FIN).
pub fn agent_hello_frame(hello: &AgentHello) -> Result<Vec<u8>, Error> {
    let mut payload = Vec::new();
    put_str(&mut payload, "version", &hello.version.to_string());
    put_item(
        &mut payload,
        "max-frame-size",
        &Data::Uint32(hello.max_frame_size),
    );
    put_str(&mut payload, "capabilities", &hello.capabilities.join(","));
    encode_frame(FrameType::AgentHello, FLAG_FIN, 0, 0, &payload)
}

/// Validates an AGENT-HELLO payload against what HAProxy requires (SPOE.txt 3.2.5 and 3.5):
///
/// * `version` must parse and fall in [`SUPPORTED_VERSIONS`], else BAD_VERSION (8), or INVALID
///   (4) if it does not parse;
/// * `max-frame-size` must be an integer in `256..=local_max`, else BAD_FRAME_SIZE (9);
/// * both must be present, else NO_VERSION (5) or NO_FRAME_SIZE (6).
///
/// `capabilities` is read when present and treated as empty otherwise. HAProxy 3.x does not
/// require it either, although SPOE.txt lists it as mandatory.
pub fn decode_agent_hello(payload: &[u8], local_max: u32) -> Result<AgentHello, Error> {
    let mut version = None;
    let mut max = None;
    let mut caps = Vec::new();
    for (key, value) in decode_kv(payload)? {
        match key.as_slice() {
            b"version" => {
                let Data::String(text) = value else {
                    return Err(protocol(StatusCode::INVALID, "version must be a string"));
                };
                let parsed = Version::parse(&text)
                    .ok_or_else(|| protocol(StatusCode::INVALID, "version is not Major.Minor"))?;
                let supported = SUPPORTED_VERSIONS
                    .iter()
                    .any(|(lo, hi)| parsed >= *lo && parsed <= *hi);
                if !supported {
                    return Err(protocol(
                        StatusCode::BAD_VERSION,
                        "unsupported SPOP version",
                    ));
                }
                version = Some(parsed);
            }
            b"max-frame-size" => {
                let size = value.as_integer().ok_or_else(|| {
                    protocol(StatusCode::INVALID, "max-frame-size must be an integer")
                })?;
                if size < i128::from(MIN_FRAME_SIZE) || size > i128::from(local_max) {
                    return Err(protocol(
                        StatusCode::BAD_FRAME_SIZE,
                        "max-frame-size out of range",
                    ));
                }
                max = u32::try_from(size).ok();
            }
            b"capabilities" => {
                let Data::String(text) = value else {
                    return Err(protocol(
                        StatusCode::INVALID,
                        "capabilities must be a string",
                    ));
                };
                caps = parse_capabilities(&text)?;
            }
            _ => {}
        }
    }
    Ok(AgentHello {
        version: version
            .ok_or_else(|| protocol(StatusCode::NO_VERSION, "version value not found"))?,
        max_frame_size: max
            .ok_or_else(|| protocol(StatusCode::NO_FRAME_SIZE, "max-frame-size value not found"))?,
        capabilities: caps,
    })
}

fn protocol(status: StatusCode, reason: &'static str) -> Error {
    Error::Protocol { status, reason }
}
