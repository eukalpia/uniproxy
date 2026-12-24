//! One HTTP/2 request of a check, on a connection the check opened: the request, then the reply.
//! The connection is ours alone and ends with the check. The reply is bounded in the size of its
//! headers and of its body; the time is the check's, set by the caller.

use uniproxy_buf::Buf;
use uniproxy_h2conn::{Connection, Event, Settings};
use uniproxy_rt::{self as rt, AsyncStream};

use super::http_probe::recv_into;

/// Most bytes of the response headers a check accepts.
pub(super) const HEADERS_LIMIT: usize = 16 * 1024;

/// What the server answered. Header names are lowercase.
#[derive(Debug, Default)]
pub(super) struct Reply {
    pub status: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub trailers: Vec<(String, String)>,
}

/// The pseudo-headers and headers of the request, and its body.
pub(super) struct Request<'a> {
    pub fields: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Option<&'a [u8]>,
}

/// Sends `req` and reads the reply. `body_limit` bounds the body; more is an error.
pub(super) async fn exchange<S: AsyncStream>(conn: &S, req: Request<'_>, body_limit: usize) -> Result<Reply, String> {
    let started = rt::now();
    let now_ms = || rt::now().saturating_duration_since(started).as_millis() as u64;
    let mut h2 = Connection::client(Settings::client());
    let fields: Vec<(&[u8], &[u8])> = req.fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
    let stream = h2.open(&fields, req.body.is_none()).map_err(|e| format!("HTTP/2 request: {e:?}"))?;
    if let Some(body) = req.body {
        let sent = h2.send_data(stream, body, true).map_err(|e| format!("HTTP/2 body: {e:?}"))?;
        if sent != body.len() {
            return Err("HTTP/2 body does not fit the window of a check".into());
        }
    }
    let mut reply = Reply::default();
    let mut inbuf: Vec<u8> = Vec::new();
    let mut header_bytes = 0usize;
    let mut done = false;
    while !done {
        flush(conn, &mut h2).await?;
        let mut incoming = Vec::new();
        if recv_into(conn, &mut incoming, 16 * 1024).await? == 0 {
            return Err("Layer4 closed before the end of the HTTP/2 reply".into());
        }
        inbuf.extend_from_slice(&incoming);
        loop {
            let used = h2.feed(&inbuf, now_ms()).map_err(|e| format!("HTTP/2 reply: {e:?}"))?;
            inbuf.drain(..used);
            if used == 0 || inbuf.is_empty() {
                break;
            }
        }
        while let Some(event) = h2.poll_event() {
            match event {
                Event::Response { stream: s, headers, end_stream } if s == stream => {
                    let fields = to_strings(&headers);
                    header_bytes += fields.iter().map(|(n, v)| n.len() + v.len()).sum::<usize>();
                    if header_bytes > HEADERS_LIMIT {
                        return Err("Layer7 invalid response: headers too large".into());
                    }
                    // An interim (1xx) head is replaced by the real one that follows.
                    let status: Option<u16> = fields.iter().find(|(n, _)| n == ":status").and_then(|(_, v)| v.parse().ok());
                    if reply.status.is_none_or(|s| s < 200) {
                        reply.status = status;
                        reply.headers = fields.into_iter().filter(|(n, _)| !n.starts_with(':')).collect();
                    }
                    done = end_stream && reply.status.is_some_and(|s| s >= 200);
                }
                Event::Data { stream: s, data, end_stream } if s == stream => {
                    if reply.body.len() + data.len() > body_limit {
                        return Err("Layer7 invalid response: body too large".into());
                    }
                    reply.body.extend_from_slice(&data);
                    h2.consumed(stream, data.len());
                    done |= end_stream;
                }
                Event::Trailers { stream: s, headers } if s == stream => {
                    reply.trailers = to_strings(&headers);
                    done = true;
                }
                Event::Reset { stream: s, code, .. } if s == stream => return Err(format!("Layer7 reset by the server: {code:?}")),
                // GOAWAY too: a server that leaves still answers what it has taken, and what it has
                // not is reset.
                _ => {}
            }
        }
    }
    flush(conn, &mut h2).await?;
    if reply.status.is_none() {
        return Err("Layer7 invalid response: no :status".into());
    }
    Ok(reply)
}

/// Writes what the connection has to say.
async fn flush<S: AsyncStream>(conn: &S, h2: &mut Connection) -> Result<(), String> {
    let out = h2.pending_output().to_vec();
    if out.is_empty() {
        return Ok(());
    }
    let n = out.len();
    let (r, _) = conn.send_all(Buf::from_vec(out)).await;
    r.map_err(|e| format!("Layer4 write error: {e}"))?;
    h2.consume_output(n);
    Ok(())
}

fn to_strings(fields: &uniproxy_h2conn::Fields) -> Vec<(String, String)> {
    fields
        .iter()
        .map(|(n, v)| (String::from_utf8_lossy(n).to_ascii_lowercase(), String::from_utf8_lossy(v).into_owned()))
        .collect()
}
