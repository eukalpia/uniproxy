//! The reply of an HTTP check and the steps of a TCP check: what the probe sends and whether
//! the answer passes. The check loop itself is in `health.rs`.

use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream};

use super::*;

/// True when the HTTP reply passes: the expect rules (all must hold; `!` inverts), or with no
/// rules, a 2xx or 3xx status. Pure, so tests can call it with any input.
pub fn http_expect_ok(p: &HttpProbe, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
    http_expect_failure(p, status, headers, body).is_ok()
}

/// `Ok` when the reply passes. `Err` carries the `comment` of the first rule that fails (if it has one).
pub(super) fn http_expect_failure<'a>(
    p: &'a HttpProbe,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), Option<&'a str>> {
    if p.rules.is_empty() {
        return if (200..400).contains(&status) { Ok(()) } else { Err(None) };
    }
    match p.rules.iter().find(|r| test_matches(&r.test, status, headers, body) == r.negate) {
        None => Ok(()),
        Some(r) => Err(r.comment.as_deref()),
    }
}

pub(super) fn test_matches(t: &Test, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
    match t {
        Test::Status(ranges) => ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&status)),
        Test::RStatus(re) => re.as_ref().is_some_and(|re| re.is_match(status.to_string().as_bytes())),
        Test::Bytes(needle) => contains(body, needle),
        Test::RString(re) => re.as_ref().is_some_and(|re| re.is_match(body)),
        Test::Header { name, value } => headers
            .iter()
            .any(|(n, v)| n == name && value.as_ref().is_none_or(|want| want == v)),
    }
}

pub(super) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

/// Reads at most `cap` bytes in total into `acc`. Returns the bytes this read brought (0 at EOF).
pub(super) async fn recv_into<S: AsyncStream>(conn: &S, acc: &mut Vec<u8>, cap: usize) -> Result<usize, String> {
    let (r, buf) = conn.recv(rt::buf_pool().get()).await;
    match r {
        Ok(0) => Ok(0),
        Ok(n) => {
            let data = buf.as_slice();
            let take = n.min(data.len()).min(cap.saturating_sub(acc.len()));
            acc.extend_from_slice(&data[..take]);
            Ok(n)
        }
        Err(e) => Err(format!("Layer4 read error: {e}")),
    }
}

/// Runs tcp-check steps. The reply window restarts at each `send`; `expect` reads until its
/// rule holds or the window reaches [`READ_LIMIT`].
pub(super) async fn run_steps<S: AsyncStream>(conn: &S, steps: &[Step]) -> Result<(), String> {
    let mut window: Vec<u8> = Vec::new();
    for step in steps {
        match step {
            Step::Send(bytes) => {
                window.clear();
                let (r, _) = conn.send_all(Buf::from_vec(bytes.clone())).await;
                r.map_err(|e| format!("Layer4 write error: {e}"))?;
            }
            Step::Expect(want, comment) => {
                while !want.matches(&window) {
                    if window.len() >= READ_LIMIT {
                        return Err(with_comment("Layer7 unexpected reply: no match within 16 KiB".into(), comment.as_deref()));
                    }
                    if recv_into(conn, &mut window, READ_LIMIT).await? == 0 {
                        return Err(with_comment("Layer4 closed before the expected reply".into(), comment.as_deref()));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sends the request and reads the reply: the head always; the body only when an `expect`
/// rule looks at it (up to 16 KiB, or Content-Length when smaller).
pub(super) async fn http_exchange<S: AsyncStream>(
    conn: &S,
    req: Vec<u8>,
    p: &HttpProbe,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let (r, _) = conn.send_all(Buf::from_vec(req)).await;
    r.map_err(|e| format!("Layer4 write error: {e}"))?;
    let need_body = p.rules.iter().any(|r| matches!(r.test, Test::Bytes(_) | Test::RString(_)));
    let cap = HEAD_LIMIT + READ_LIMIT;
    let mut acc: Vec<u8> = Vec::new();
    let head_end = loop {
        if let Some(pos) = find(&acc, b"\r\n\r\n") {
            break pos + 4;
        }
        if acc.len() >= HEAD_LIMIT {
            return Err("Layer7 invalid response: headers too large".into());
        }
        if recv_into(conn, &mut acc, cap).await? == 0 {
            return Err("Layer4 closed before the end of the headers".into());
        }
    };
    let (status, headers, content_len) = parse_head(&acc[..head_end - 4])?;
    if need_body {
        let want = content_len.unwrap_or(READ_LIMIT).min(READ_LIMIT);
        while acc.len() - head_end < want {
            if recv_into(conn, &mut acc, cap).await? == 0 {
                break;
            }
        }
    }
    let body_end = acc.len().min(head_end + READ_LIMIT);
    Ok((status, headers, acc[head_end.min(body_end)..body_end].to_vec()))
}

type Head = (u16, Vec<(String, String)>, Option<usize>);

/// Parses `HTTP/1.x NNN` and the header lines. Header names come back lowercase.
pub(super) fn parse_head(head: &[u8]) -> Result<Head, String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let rest = status_line
        .strip_prefix("HTTP/1.")
        .ok_or_else(|| "Layer7 invalid response: not an HTTP/1 reply".to_string())?;
    let code = rest.get(2..5).filter(|_| rest.as_bytes().get(1) == Some(&b' '));
    let status = code
        .and_then(|c| c.parse::<u16>().ok())
        .filter(|c| (100..=999).contains(c))
        .ok_or_else(|| "Layer7 invalid response: bad status line".to_string())?;
    let mut headers = Vec::new();
    let mut content_len = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_len = value.parse::<usize>().ok();
            }
            headers.push((name, value));
        }
    }
    Ok((status, headers, content_len))
}

pub(super) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
