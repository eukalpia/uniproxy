//! The reply of an HTTP check and the steps of a TCP check: what the probe sends and whether
//! the answer passes. The check loop itself is in `health.rs`.

use std::cell::Cell;

use uniproxy_acl::conv::Scratch;
use uniproxy_buf::Buf;
use uniproxy_h1::{ChunkedDecoder, Limits};
use uniproxy_rt::{self as rt, AsyncStream};

use super::*;

/// True when the HTTP reply passes: the expect rules (all must hold; `!` inverts), or with no
/// rules, a 2xx or 3xx status. Pure, so tests can call it with any input.
pub fn http_expect_ok(p: &HttpProbe, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
    http_verdict(p, status, headers, body).is_ok()
}

/// What the rules make of a reply. `Err` carries the `comment` of the first rule that fails, if it
/// has one.
pub(super) fn http_verdict<'a>(
    p: &'a HttpProbe,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Outcome, Option<&'a str>> {
    if p.rules.is_empty() {
        return if (200..400).contains(&status) { Ok(Outcome::Pass) } else { Err(None) };
    }
    match p.rules.iter().find(|r| test_matches(&r.test, status, headers, body) == r.negate) {
        Some(r) if r.opts.drain_on_mismatch => Ok(Outcome::Drain),
        Some(r) => Err(r.comment.as_deref()),
        None if p.rules.last().is_some_and(|r| r.opts.drain_on_match) => Ok(Outcome::Drain),
        None => Ok(Outcome::Pass),
    }
}

pub(super) fn test_matches(t: &Test, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
    match t {
        Test::Status(ranges) => ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&status)),
        Test::RStatus(re) => re.as_ref().is_some_and(|re| re.is_match(status.to_string().as_bytes())),
        Test::Bytes(needle) => contains(body, needle),
        Test::RString(re) => re.as_ref().is_some_and(|re| re.is_match(body)),
        Test::Header { name, value, whole } => headers.iter().filter(|(n, _)| name.matches(n)).any(|(_, line)| match value {
            None => true,
            Some(want) if *whole => want.matches(line),
            Some(want) => line.split(',').any(|v| want.matches(v.trim())),
        }),
    }
}

impl Like {
    fn matches(&self, s: &str) -> bool {
        match self {
            Like::Text(PatternHow::Begins, t) => s.starts_with(t),
            Like::Text(PatternHow::Ends, t) => s.ends_with(t),
            Like::Text(PatternHow::Contains, t) => s.contains(t),
            Like::Text(_, t) => s == t,
            Like::Regex(re) => re.as_ref().is_some_and(|re| re.is_match(s.as_bytes())),
        }
    }
}

pub(super) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

/// Reads at most `cap` bytes in total into `acc`. Returns the bytes this read brought (0 at EOF), of
/// which there may be more than `acc` had room for.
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

/// Runs tcp-check steps on one connection. The reply window restarts at each `send` (the input
/// buffer is released then, as HAProxy does). `expect` reads until it is clear whether its rule
/// holds. The variables are those of the check run, so `vars` may come from earlier connections.
/// `comment` is told that of the step that is running, for the reason of a timeout.
pub(super) async fn run_steps<'a, S: AsyncStream>(
    conn: &S,
    steps: &'a [Step],
    server: &str,
    comment: &Cell<Option<&'a str>>,
    vars: &mut Vars,
) -> Result<Outcome, String> {
    let mut window: Vec<u8> = Vec::new();
    let mut scratch = Scratch::default();
    // Of the `send` that comes next.
    let mut said: Option<&'a str> = None;
    for step in steps {
        comment.set(said);
        match step {
            Step::Send(bytes) => {
                window.clear();
                send(conn, bytes.clone(), said.take()).await?;
            }
            Step::SendFmt(f) => {
                window.clear();
                send(conn, render_raw(f, vars, server, &mut scratch), said.take()).await?;
            }
            Step::SendBinaryFmt(f) => {
                window.clear();
                let text = String::from_utf8_lossy(&render_raw(f, vars, server, &mut scratch)).into_owned();
                let bytes = uniproxy_config::health_parse::parse_hex(&text).map_err(|e| format!("send-binary-lf: {e}"))?;
                send(conn, bytes, said.take()).await?;
            }
            Step::Var(action) => action.run(vars, server, &mut scratch),
            Step::Comment(text) => said = Some(text),
            Step::Expect(want, said, opts) => {
                comment.set(said.as_deref());
                let rendered = render_want(want, vars, server, &mut scratch).map_err(|e| with_comment(e, said.as_deref()))?;
                match expect(conn, &mut window, rendered.as_ref().unwrap_or(want), opts.min_recv).await {
                    Ok(()) => {}
                    Err(_) if opts.drain_on_mismatch => return Ok(Outcome::Drain),
                    Err(why) => return Err(with_comment(why, said.as_deref())),
                }
            }
        }
    }
    let drains = matches!(steps.last(), Some(Step::Expect(_, _, opts)) if opts.drain_on_match);
    Ok(if drains { Outcome::Drain } else { Outcome::Pass })
}

/// The match of an `expect` with its formats rendered now; `None` when it has none.
fn render_want(want: &Want, vars: &Vars, server: &str, scratch: &mut Scratch) -> Result<Option<Want>, String> {
    Ok(match want {
        Want::Fmt { fmt, hex } => {
            let text = render_raw(fmt, vars, server, scratch);
            let bytes = if *hex { uniproxy_config::health_parse::parse_hex(&String::from_utf8_lossy(&text)).map_err(|e| format!("binary-lf: {e}"))? } else { text };
            Some(Want::Bytes(bytes))
        }
        Want::Not(inner) => render_want(inner, vars, server, scratch)?.map(|w| Want::Not(Box::new(w))),
        _ => None,
    })
}

/// Reads until it is clear whether `want` holds; `Err` says why it does not. With `min` the first
/// look at so many bytes decides; without it, what is not there yet may still come.
async fn expect<S: AsyncStream>(conn: &S, window: &mut Vec<u8>, want: &Want, min: Option<u32>) -> Result<(), String> {
    let (want, negate) = match want {
        Want::Not(want) => (&**want, true),
        want => (want, false),
    };
    let needle = if let Want::Bytes(b) = want { b.len() } else { 0 };
    let least = needle.max(min.unwrap_or(0) as usize).clamp(1, READ_LIMIT);
    loop {
        let over = if window.len() >= READ_LIMIT {
            Some("Layer7 unexpected reply: no match within 16 KiB")
        } else if window.len() < least || !want.matches(window) && min.is_none() {
            match recv_into(conn, window, READ_LIMIT).await? {
                // A server that says nothing is not well, whatever it was not to say.
                0 if window.is_empty() => return Err("Layer4 closed before the expected reply".into()),
                0 => Some("Layer4 closed before the expected reply"),
                _ => continue,
            }
        } else {
            None
        };
        return match want.matches(window) {
            found if found != negate => Ok(()),
            true => Err("Layer7 unexpected reply: it has what must not come".into()),
            false => Err(over.unwrap_or("Layer7 unexpected reply: no match").into()),
        };
    }
}

/// `comment`: for the reason, if it cannot be sent.
async fn send<S: AsyncStream>(conn: &S, bytes: Vec<u8>, comment: Option<&str>) -> Result<(), String> {
    let (r, _) = conn.send_all(Buf::from_vec(bytes)).await;
    r.map_err(|e| with_comment(format!("Layer4 write error: {e}"), comment))
}

/// The bytes of a format, as they render, with the variables of the run.
fn render_raw(f: &Fmt, vars: &Vars, server: &str, scratch: &mut Scratch) -> Vec<u8> {
    let mut out = Vec::new();
    f.render_raw(&CheckCtx { vars, server }, scratch, &mut out);
    out
}

/// What a server has said to an HTTP check.
pub(super) struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Sends the request and reads the reply: the head always; the body only when an `expect`
/// rule looks at it (up to 16 KiB, or Content-Length when smaller, or as much as the rules say
/// is enough for them). The body is the content: what `Transfer-Encoding: chunked` adds is gone.
///
/// With `keep` all of the body is read, for the connection to be used again, and the second value says
/// whether it can be.
pub(super) async fn http_exchange<S: AsyncStream>(conn: &S, req: Vec<u8>, p: &HttpProbe, keep: bool) -> Result<(Answer, bool), String> {
    send(conn, req, p.send_comment.as_deref()).await?;
    let of_body = |r: &Rule| match &r.test {
        Test::Bytes(needle) => Some(r.opts.min_recv.map_or(READ_LIMIT, |n| needle.len().max(n as usize))),
        Test::RString(_) => Some(r.opts.min_recv.map_or(READ_LIMIT, |n| n as usize)),
        _ => None,
    };
    let need_body = p.rules.iter().filter_map(of_body).max().or(keep.then_some(0)).map(|n| if keep { READ_LIMIT } else { n });
    let mut acc: Vec<u8> = Vec::new();
    let (http11, (status, headers, content_len)) = loop {
        let head = read_head(conn, &mut acc).await?;
        // `103 Early Hints` and its like say something of the reply that is still to come. After 101
        // there is none.
        if !(100..200).contains(&head.1.0) || head.1.0 == 101 {
            break head;
        }
    };
    let none = p.method == "HEAD" || matches!(status, 101 | 204 | 304);
    let ends = headers.iter().any(|(name, value)| name == "connection" && value.split(',').any(|v| v.trim().eq_ignore_ascii_case("close")));
    // Only what is known to be the whole of the reply leaves the connection as it was.
    let mut whole = none && acc.is_empty();
    // What has come with the head is the beginning of the body.
    let mut body = acc;
    if let Some(enough) = need_body.filter(|_| !(keep && none)) {
        let enough = enough.min(READ_LIMIT);
        if is_chunked(&headers) {
            (body, whole) = read_chunks(conn, body, enough).await?;
        } else {
            let want = content_len.unwrap_or(READ_LIMIT).min(enough);
            while body.len() < want {
                if recv_into(conn, &mut body, READ_LIMIT).await? == 0 {
                    break;
                }
            }
            whole = content_len == Some(body.len());
        }
    }
    body.truncate(READ_LIMIT);
    Ok((Answer { status, headers, body }, keep && whole && http11 && !ends && status != 101))
}

/// Reads up to the end of a head and takes it out of `acc`, which keeps what has come after it.
/// Also whether it is one of HTTP/1.1.
async fn read_head<S: AsyncStream>(conn: &S, acc: &mut Vec<u8>) -> Result<(bool, Head), String> {
    loop {
        if let Some(pos) = find(acc, b"\r\n\r\n") {
            let (http11, head) = (acc.starts_with(b"HTTP/1.1"), parse_head(&acc[..pos]));
            acc.drain(..pos + 4);
            return Ok((http11, head?));
        }
        if acc.len() >= HEAD_LIMIT {
            return Err("Layer7 invalid response: headers too large".into());
        }
        // One read more at most, so nothing of it is cut off.
        if recv_into(conn, acc, usize::MAX).await? == 0 {
            return Err("Layer4 closed before the end of the headers".into());
        }
    }
}

fn is_chunked(headers: &[(String, String)]) -> bool {
    let coding = headers.iter().rev().find(|(name, _)| name == "transfer-encoding").and_then(|(_, value)| value.rsplit(',').next());
    coding.is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"))
}

/// The content of a chunked body whose beginning is `raw`: `enough` of it, or what there is; and whether
/// that was all, with nothing after it.
async fn read_chunks<S: AsyncStream>(conn: &S, mut raw: Vec<u8>, enough: usize) -> Result<(Vec<u8>, bool), String> {
    let mut chunks = ChunkedDecoder::new(Limits::default());
    let mut body = Vec::new();
    loop {
        let mut rest = &raw[..];
        while !rest.is_empty() && body.len() < enough {
            let got = chunks.decode(rest).map_err(|_| "Layer7 invalid response: bad chunked body")?;
            if let Some(data) = got.data {
                body.extend_from_slice(&rest[data]);
            }
            rest = &rest[got.consumed..];
            if got.done {
                return Ok((body, rest.is_empty()));
            }
        }
        raw.clear();
        // One read at a time, so nothing of it is cut off.
        if body.len() >= enough || recv_into(conn, &mut raw, usize::MAX).await? == 0 {
            return Ok((body, false));
        }
    }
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
