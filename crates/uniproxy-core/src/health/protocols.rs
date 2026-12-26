//! Wire-level checks of `option mysql-check`, `pgsql-check`, `ldap-check` and `ssl-hello-chk`
//! (HAProxy `tcpcheck.c`). Each check has its request bytes and a judge for the reply. The
//! judge sees everything received so far and answers `Ok(None)` while more bytes are needed,
//! so a reply in pieces is judged once it is complete, and a closed connection is judged on
//! what arrived.

use std::time::{SystemTime, UNIX_EPOCH};

use uniproxy_buf::Buf;
use uniproxy_config::model::{CheckKind, MysqlMode, user_problem};
use uniproxy_rt::AsyncStream;

use super::http_probe::recv_into;
use super::READ_LIMIT;

/// What a check sends and judges after the connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protocol {
    Mysql { user: Option<String>, mode: MysqlMode },
    Pgsql { user: String },
    Ldap,
    SslHello,
    Spop,
}

/// A reply judged so far: `Ok(None)` waits for more bytes, `Err` fails the check.
pub type Judged<T> = Result<Option<T>, String>;

const TRUNCATED: &str = "Layer7 invalid response: truncated";
const TOO_LARGE: &str = "Layer7 invalid response: longer than 16 KiB";
const NOT_LDAP: &str = "Not LDAPv3 protocol";
/// Longest error text kept in a reason; the server controls its length.
const TEXT_LIMIT: usize = 200;

/// Runs one wire check on a connected stream: request(s), then the reply judged.
pub async fn run<S: AsyncStream>(conn: &S, proto: &Protocol) -> Result<(), String> {
    let mut acc = Vec::new();
    match proto {
        Protocol::Mysql { user, mode } => {
            let greeting = read_until(conn, &mut acc, mysql_greeting).await?;
            let Some(user) = user else { return Ok(()) };
            send(conn, mysql_request(user, *mode)?).await?;
            read_until(conn, &mut acc, |a, eof| mysql_reply(a, greeting, eof)).await
        }
        Protocol::Pgsql { user } => {
            send(conn, pgsql_request(user)?).await?;
            read_until(conn, &mut acc, pgsql_reply).await
        }
        Protocol::Ldap => {
            send(conn, LDAP_BIND_REQUEST.to_vec()).await?;
            read_until(conn, &mut acc, ldap_bind_reply).await
        }
        Protocol::SslHello => {
            // The server does not judge the time; it only has to be a plausible Unix time.
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            send(conn, ssl_hello_request(u32::try_from(now).unwrap_or(u32::MAX))).await?;
            read_until(conn, &mut acc, ssl_hello_reply).await
        }
        Protocol::Spop => run_spop_check(conn).await,
    }
}

/// SPOP health check (`option spop-check`, SPOE.txt 3.2.3 & 3.2.5): sends HAPROXY-HELLO with
/// `healthcheck: true`, expects a valid AGENT-HELLO (SPOP 2.0, valid max-frame-size), then closes.
async fn run_spop_check<S: AsyncStream>(conn: &S) -> Result<(), String> {
    let cfg = uniproxy_spoe::ClientConfig {
        healthcheck: true,
        pipelining: false,
        ..uniproxy_spoe::ClientConfig::default()
    };
    let mut session = uniproxy_spoe::ClientSession::new(cfg)
        .map_err(|e| format!("Layer7 SPOP check init error: {e}"))?;
    send(conn, session.take_outbound()).await?;
    let mut acc = Vec::new();
    loop {
        if acc.len() >= READ_LIMIT {
            return Err("Layer7 SPOP check: AGENT-HELLO larger than 16 KiB".into());
        }
        let before = acc.len();
        if recv_into(conn, &mut acc, READ_LIMIT).await? == 0 {
            return Err("Layer4 closed before AGENT-HELLO".into());
        }
        // Not by the length of the read: what is beyond the limit was not kept.
        if let Some(event) = session.feed(&acc[before..]).into_iter().next() {
            match event {
                uniproxy_spoe::Event::Ready(_) => return Ok(()),
                uniproxy_spoe::Event::Disconnect { status, message } => {
                    return Err(format!("Layer7 SPOP agent disconnect ({}): {}", status.0, clean(message.as_bytes())));
                }
                uniproxy_spoe::Event::Error { status, reason } => {
                    return Err(format!("Layer7 SPOP protocol error ({}): {reason}", status.0));
                }
                uniproxy_spoe::Event::Ack { .. } => {
                    return Err("Layer7 SPOP check: unexpected ACK before AGENT-HELLO".into());
                }
            }
        }
    }
}

async fn send<S: AsyncStream>(conn: &S, bytes: Vec<u8>) -> Result<(), String> {
    let (r, _) = conn.send_all(Buf::from_vec(bytes)).await;
    r.map_err(|e| format!("Layer4 write error: {e}"))
}

/// Reads until `judge` answers. The judge gets `eof = true` once the peer closed, and must answer then.
async fn read_until<S: AsyncStream, T>(
    conn: &S,
    acc: &mut Vec<u8>,
    judge: impl Fn(&[u8], bool) -> Judged<T>,
) -> Result<T, String> {
    loop {
        if let Some(done) = judge(acc.as_slice(), false)? {
            return Ok(done);
        }
        if acc.len() >= READ_LIMIT {
            return Err("Layer7 unexpected reply: no match within 16 KiB".into());
        }
        if recv_into(conn, acc, READ_LIMIT).await? == 0 {
            return judge(acc.as_slice(), true)?.ok_or_else(|| "Layer4 closed before the expected reply".into());
        }
    }
}

fn incomplete<T>(eof: bool) -> Judged<T> {
    if eof { Err(TRUNCATED.into()) } else { Ok(None) }
}

/// Little-endian 3-byte length at the start of `b`.
fn le24(b: &[u8]) -> Option<usize> {
    match *b {
        [a, c, d, ..] => Some(usize::from(a) | usize::from(c) << 8 | usize::from(d) << 16),
        _ => None,
    }
}

fn be32(b: &[u8]) -> Option<usize> {
    match *b {
        [a, c, d, e, ..] => Some(usize::try_from(u32::from_be_bytes([a, c, d, e])).unwrap_or(usize::MAX)),
        _ => None,
    }
}

fn be16(b: &[u8]) -> Option<usize> {
    match *b {
        [a, c, ..] => Some(usize::from(u16::from_be_bytes([a, c]))),
        _ => None,
    }
}

/// Server text with control characters removed and a length cap, for a reason line.
fn clean(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().filter(|c| !c.is_control()).take(TEXT_LIMIT).collect()
}

// ---------------------------------------------------------------- mysql

/// Handshake response of `option mysql-check user <name> [post-41|pre-41]`, then `COM_QUIT`
/// (tcpcheck.c `mysql41_req` / `mysql40_req`).
pub fn mysql_request(user: &str, mode: MysqlMode) -> Result<Vec<u8>, String> {
    if let Some(problem) = user_problem(&CheckKind::Mysql { user: None, mode }, user) {
        return Err(problem.into());
    }
    let mut payload = Vec::new();
    match mode {
        MysqlMode::Post41 => {
            payload.extend_from_slice(&[0x00, 0x82, 0x00, 0x00]); // client capabilities
            payload.extend_from_slice(&[0x00, 0x80, 0x00, 0x01]); // max packet
            payload.push(0x21); // character set utf8
            payload.extend_from_slice(&[0; 23]);
        }
        MysqlMode::Pre41 => payload.extend_from_slice(&[0x00, 0x80, 0x00, 0x00, 0x01]),
    }
    payload.extend_from_slice(user.as_bytes());
    payload.extend_from_slice(&[0x00, 0x00]); // user terminator, filler
    let [len0, len1, len2, _] = (payload.len() as u32).to_le_bytes();
    let mut out = vec![len0, len1, len2, 0x01];
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x01]); // COM_QUIT, sequence 0
    Ok(out)
}

/// The first packet: the server greeting. Answers the end offset of that packet.
pub fn mysql_greeting(acc: &[u8], eof: bool) -> Judged<usize> {
    let Some(end) = mysql_packet_end(acc, 0, eof)? else { return Ok(None) };
    let pkt = acc.get(..end).unwrap_or(&[]);
    if pkt.get(4) == Some(&0xff) {
        return Err(mysql_error(pkt));
    }
    Ok(Some(end))
}

/// The reply after the handshake, which starts at `greeting`. Any packet that is not an error
/// passes (tcpcheck.c `tcpcheck_mysql_expect_ok`).
pub fn mysql_reply(acc: &[u8], greeting: usize, eof: bool) -> Judged<()> {
    let Some(end) = mysql_packet_end(acc, greeting, eof)? else { return Ok(None) };
    let pkt = acc.get(greeting..end).unwrap_or(&[]);
    if pkt.get(4) == Some(&0xff) {
        return Err(mysql_error(pkt));
    }
    Ok(Some(()))
}

/// End offset of the complete packet at `at`, or `None` while it is still arriving.
fn mysql_packet_end(acc: &[u8], at: usize, eof: bool) -> Judged<usize> {
    let rest = acc.get(at..).unwrap_or(&[]);
    if rest.len() < 5 {
        return incomplete(eof);
    }
    let Some(plen) = le24(rest) else { return Ok(None) };
    let end = at.saturating_add(plen).saturating_add(4);
    if end > READ_LIMIT {
        return Err(TOO_LARGE.into());
    }
    if acc.len() < end {
        return incomplete(eof);
    }
    Ok(Some(end))
}

/// ERR_Packet text: `0xff`, error code (2 bytes), message. `pkt` is the whole packet.
fn mysql_error(pkt: &[u8]) -> String {
    match pkt {
        [_, _, _, _, 0xff, c0, c1, text @ ..] if !text.is_empty() => {
            let code = u16::from_le_bytes([*c0, *c1]);
            format!("Layer7 MySQL error {code}: {}", clean(text))
        }
        _ => "Layer7 invalid response: bad MySQL error packet".into(),
    }
}

// ---------------------------------------------------------------- pgsql

/// StartupMessage for `user` (tcpcheck.c `do_parse_pgsql_check_opt`): protocol 3.0, `user`, the name.
pub fn pgsql_request(user: &str) -> Result<Vec<u8>, String> {
    if let Some(problem) = user_problem(&CheckKind::Pgsql { user: String::new() }, user) {
        return Err(problem.into());
    }
    let len = u32::try_from(user.len() + 15).map_err(|_| "user не помещается в пакет проверки".to_string())?;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(&[0x00, 0x03, 0x00, 0x00]);
    out.extend_from_slice(b"user\0");
    out.extend_from_slice(user.as_bytes());
    out.extend_from_slice(&[0x00, 0x00]);
    Ok(out)
}

/// `R` with AuthenticationOk passes; `E` fails with the server's message; anything else fails.
pub fn pgsql_reply(acc: &[u8], eof: bool) -> Judged<()> {
    if acc.len() < 5 && !eof {
        return Ok(None);
    }
    if acc.first() == Some(&b'E') {
        // The whole error message is the reply; its length is capped like any other read.
        let total = match acc.get(1..5).and_then(be32) {
            Some(n) => n.saturating_add(1).min(READ_LIMIT),
            None => acc.len(),
        };
        if acc.len() < total && !eof {
            return Ok(None);
        }
        return Err(pgsql_error(acc.get(..total.min(acc.len())).unwrap_or(&[])));
    }
    if acc.len() < 9 && !eof {
        return Ok(None);
    }
    // 'R', length 8, auth type 0x00 / 0x02..0x07 / 0x09 / 0x0A (tcpcheck.c rbinary).
    match acc {
        [0x52, 0, 0, 0, _, 0, 0, 0, 0x00 | 0x02..=0x07 | 0x09 | 0x0A, ..] => Ok(Some(())),
        _ => Err("PostgreSQL unknown error".into()),
    }
}

/// The `M` (message) field of an ErrorResponse; falls back to a generic reason.
fn pgsql_error(pkt: &[u8]) -> String {
    let mut fields = pkt.get(5..).unwrap_or(&[]);
    while let [kind, rest @ ..] = fields {
        if *kind == 0 {
            break;
        }
        let Some(nul) = rest.iter().position(|&b| b == 0) else { break };
        if *kind == b'M' {
            return format!("Layer7 PostgreSQL error: {}", clean(rest.get(..nul).unwrap_or(&[])));
        }
        fields = rest.get(nul + 1..).unwrap_or(&[]);
    }
    "Layer7 PostgreSQL error reply".into()
}

// ---------------------------------------------------------------- ldap

/// Anonymous simple BindRequest, messageID 1 (tcpcheck.c `ldap_req`).
pub const LDAP_BIND_REQUEST: [u8; 14] = [0x30, 0x0C, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00];

/// BindResponse with resultCode 0 passes (tcpcheck.c `tcpcheck_ldap_expect_bindrsp`). The
/// message length is bounded by the read limit; the message is judged only when complete.
pub fn ldap_bind_reply(acc: &[u8], eof: bool) -> Judged<()> {
    // tcpcheck.c waits for 14 bytes before it looks at the first byte.
    if acc.len() < 14 && !eof {
        return Ok(None);
    }
    if acc.first() != Some(&0x30) {
        return Err(NOT_LDAP.into());
    }
    let Some(&first) = acc.get(1) else { return incomplete(eof) };
    let (len, lenfield) = if first & 0x80 != 0 {
        let n = usize::from(first & 0x7f);
        if n != 2 && n != 4 {
            return Err(NOT_LDAP.into());
        }
        let Some(bytes) = acc.get(2..2 + n) else { return incomplete(eof) };
        let len = if n == 4 { be32(bytes) } else { be16(bytes) };
        (len.unwrap_or(0), 1 + n)
    } else {
        (usize::from(first), 1)
    };
    let start = 1 + lenfield;
    let end = start.saturating_add(len);
    if end > READ_LIMIT {
        return Err(TOO_LARGE.into());
    }
    if len < 5 {
        return Err("Layer7 invalid response: LDAP message too short".into());
    }
    if acc.len() < end {
        return incomplete(eof);
    }
    let msg = acc.get(start..end).unwrap_or(&[]);
    // messageID 1 (INTEGER), protocolOp 0x61 (bindResponse).
    let [0x02, 0x01, 0x01, 0x61, resp @ ..] = msg else { return Err(NOT_LDAP.into()) };
    let Some(&l) = resp.first() else { return incomplete(eof) };
    let skip = if l & 0x80 != 0 { 1 + usize::from(l & 0x7f) } else { 1 };
    let rest = resp.get(skip..).unwrap_or(&[]);
    if rest.len() < 3 {
        return Err("Layer7 invalid response: truncated LDAP message".into());
    }
    match rest {
        // ldapResult: ENUMERATED resultCode (RFC 4511 section 4.1.9).
        [0x0A, 0x01, 0x00, ..] => Ok(Some(())),
        [0x0A, 0x01, code, ..] => Err(format!("Layer7 LDAP bind failed, resultCode {code}")),
        _ => Err(NOT_LDAP.into()),
    }
}

// ---------------------------------------------------------------- ssl hello

/// SSLv3 ClientHello with 39 common cipher suites (tcpcheck.c `sslv3_client_hello`).
/// `unix_secs` is the Random's time field.
pub fn ssl_hello_request(unix_secs: u32) -> Vec<u8> {
    // Record: type 0x16, version 3.0, length 0x79; handshake: ClientHello, length 0x75; version 3.0.
    let mut out = vec![0x16, 0x03, 0x00, 0x00, 0x79, 0x01, 0x00, 0x00, 0x75, 0x03, 0x00];
    out.extend_from_slice(&unix_secs.to_be_bytes());
    out.extend_from_slice(b"HAPROXYSSLCHK\nHAPROXYSSLCHK\n"); // 28 bytes of random
    out.push(0x00); // no session id
    out.extend_from_slice(&[0x00, 0x4E]); // 78 bytes of cipher suites
    out.extend((0x0001u16..=0x001B).chain(0x002F..=0x003A).flat_map(u16::to_be_bytes));
    out.extend_from_slice(&[0x01, 0x00]); // compression: NULL only
    out
}

/// A TLS record (handshake 0x16 or alert 0x15) passes; tcpcheck.c `rbinary ^1[56]`, `min-recv 5`.
/// Once the peer closed, the first byte alone decides, as the regex does in tcpcheck.c.
pub fn ssl_hello_reply(acc: &[u8], eof: bool) -> Judged<()> {
    if acc.len() < 5 && !eof {
        return Ok(None);
    }
    match acc.first() {
        Some(0x15 | 0x16) => Ok(Some(())),
        Some(_) => Err("Layer6 invalid response: not a TLS record".into()),
        None => Err("Layer4 closed before the expected reply".into()),
    }
}
