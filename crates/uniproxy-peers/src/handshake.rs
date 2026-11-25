//! Handshake lines and status codes (`peer_prepare_hellomsg`, `peer_prepare_status_*`,
//! `peer_get_version`). A hello is three lines, a status reply is one line.

use crate::error::Error;

/// Protocol name at the start of the first hello line.
pub const PROTO_NAME: &str = "HAProxyS";
/// Major version. Other majors are refused with 502.
pub const MAJOR_VERSION: u32 = 2;
/// Minor version sent by default.
pub const MINOR_VERSION: u32 = 1;
/// Minor version sent after a 502 (`PEER_DWNGRD_MINOR_VER`).
pub const DOWNGRADE_MINOR_VERSION: u32 = 0;
/// Relative process id HAProxy sends in the third line (it is hard-coded to 1 there).
pub const DEFAULT_RELATIVE_PID: u32 = 1;
/// Longest handshake line accepted. Longer lines are a protocol error.
pub const MAX_LINE_LEN: usize = 512;

/// Handshake succeeded.
pub const STATUS_OK: u16 = 200;
/// Local peer busy, try again later.
pub const STATUS_TRY_AGAIN: u16 = 300;
/// Protocol error (bad first line or bad third line).
pub const STATUS_PROTO: u16 = 501;
/// Unsupported version.
pub const STATUS_VERSION: u16 = 502;
/// The second line is not our local peer name.
pub const STATUS_HOST: u16 = 503;
/// The third line names a peer we do not know.
pub const STATUS_PEER: u16 = 504;

/// Encodes the three-line hello: `HAProxyS <maj>.<min>\n<remote>\n<local> <pid> <rel>\n`.
pub fn encode_hello(out: &mut Vec<u8>, minor: u32, remote: &str, local: &str, pid: u32, rel: u32) {
    out.extend_from_slice(format!("{PROTO_NAME} {MAJOR_VERSION}.{minor}\n").as_bytes());
    out.extend_from_slice(remote.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(format!("{local} {pid} {rel}\n").as_bytes());
}

/// Encodes a status line: `<code>\n`.
pub fn encode_status(code: u16) -> Vec<u8> {
    format!("{code}\n").into_bytes()
}

/// Parses `<major>.<minor>` from the text after the protocol name. Both parts are decimal
/// digits only and nothing may follow (`peer_get_version`).
pub fn parse_version(s: &[u8]) -> Result<(u32, u32), Error> {
    let dot = s
        .iter()
        .position(|&b| b == b'.')
        .ok_or(Error::Malformed("version"))?;
    let (maj, min) = (&s[..dot], &s[dot + 1..]);
    Ok((parse_digits(maj)?, parse_digits(min)?))
}

/// Parses a status line body: digits only.
pub fn parse_status(s: &[u8]) -> Result<u16, Error> {
    let v = parse_digits(s)?;
    u16::try_from(v).map_err(|_| Error::Malformed("status code"))
}

fn parse_digits(s: &[u8]) -> Result<u32, Error> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return Err(Error::Malformed("number"));
    }
    std::str::from_utf8(s)
        .ok()
        .and_then(|t| t.parse::<u32>().ok())
        .ok_or(Error::Malformed("number"))
}
