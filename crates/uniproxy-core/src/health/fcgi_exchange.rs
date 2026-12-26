//! An HTTP check of a FastCGI application (PHP-FPM `/ping`): the check is a FastCGI request for
//! the application of its route, and the answer is the CGI head and the body the application
//! writes. One request per connection, as the crate says, and the reply is bounded.

use uniproxy_config::model::FcgiCheck;
use uniproxy_fcgi::{
    Application, Decoder, EndRequest, Event, Header, HttpVersion, Protocol, Request, RequestId, Status, begin_request, decode_path, end_stdin,
    parse_cgi_head, split_target, write_params,
};
use uniproxy_rt::{self as rt, AsyncStream};

/// Most bytes of the application's STDOUT a check reads: the head and the body together.
const STDOUT_LIMIT: usize = 64 * 1024;
/// Most total wire bytes read across all FastCGI records of one check.
const WIRE_LIMIT: usize = STDOUT_LIMIT * 4;
/// Most unparsed bytes held in the FastCGI input buffer at once (a full record is <= 64 KiB + 263 B).
const MAX_INPUT: usize = 128 * 1024;
/// Most bytes of the CGI head.
const HEAD_LIMIT: usize = 16 * 1024;
/// Most header fields of the CGI head.
const FIELDS: usize = 64;

/// What the application answered.
#[derive(Debug)]
pub(super) struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Runs `app` for the request `method path` with `headers` (the host is one of them).
pub(super) async fn exchange<S: AsyncStream>(
    conn: &S,
    app: &FcgiCheck,
    method: &str,
    path: &[u8],
    headers: &[(String, Vec<u8>)],
) -> Result<Answer, String> {
    let id = RequestId::new(1).ok_or("FastCGI: bad request id")?;
    let (raw_path, _query) = split_target(path);
    let mut decoded = Vec::new();
    decode_path(raw_path, &mut decoded).map_err(|e| format!("FastCGI check path: {e}"))?;
    let fields: Vec<Header<'_>> = headers.iter().map(|(n, v)| Header { name: n.as_bytes(), value: v.as_slice() }).collect();
    let request = Request {
        method: method.as_bytes(),
        target: path,
        version: HttpVersion::Http11,
        headers: &fields,
        client: None,
        server: None,
        tls: false,
        content_length: 0,
        remote_user: None,
        path: &decoded,
        split: None,
        extra: &[],
    };
    let application = Application {
        docroot: app.docroot.as_bytes(),
        index: app.index.as_bytes(),
        pass_headers: &[],
    };
    let mut out = Vec::new();
    begin_request(&mut out, id, false);
    write_params(&mut out, id, &application, &request).map_err(|e| format!("FastCGI check request: {e}"))?;
    end_stdin(&mut out, id);
    let (r, _) = conn.send_all(uniproxy_buf::Buf::from_vec(out)).await;
    r.map_err(|e| format!("Layer4 write error: {e}"))?;

    let mut decoder = Decoder::new(id);
    let mut stdout = Vec::new();
    let mut input: Vec<u8> = Vec::new();
    let mut wire_bytes = 0usize;
    'reading: loop {
        let (r, buf) = conn.recv(rt::buf_pool().get()).await;
        let n = r.map_err(|e| format!("Layer4 read error: {e}"))?;
        if n == 0 {
            return Err("Layer4 closed before the end of the FastCGI reply".into());
        }
        let data = buf.as_slice();
        wire_bytes = wire_bytes.saturating_add(data.len());
        if wire_bytes > WIRE_LIMIT {
            return Err("Layer7 invalid response: FastCGI reply too large".into());
        }
        input.extend_from_slice(data);
        if input.len() > MAX_INPUT {
            return Err("Layer7 invalid response: FastCGI record buffer too large".into());
        }
        while !input.is_empty() {
            let step = decoder.decode(&input).map_err(|e| format!("FastCGI reply: {e}"))?;
            match step.event {
                Some(Event::Stdout(range)) => {
                    stdout.extend_from_slice(&input[range]);
                    if stdout.len() > STDOUT_LIMIT {
                        return Err("Layer7 invalid response: FastCGI output too large".into());
                    }
                }
                Some(Event::End(EndRequest { protocol, .. })) if protocol != Protocol::RequestComplete => {
                    return Err(format!("Layer7 invalid response: the FastCGI application refused the request: {protocol:?}"));
                }
                Some(Event::StdoutClosed) | Some(Event::End(_)) => {
                    input.drain(..step.consumed);
                    break 'reading;
                }
                _ => {}
            }
            if step.consumed == 0 {
                break;
            }
            input.drain(..step.consumed);
        }
    }
    let mut slots = [Header::default(); FIELDS];
    match parse_cgi_head(&stdout, HEAD_LIMIT, &mut slots) {
        Ok(Status::Complete { value, head_len }) => Ok(Answer {
            status: value.status,
            headers: value
                .headers
                .iter()
                .map(|h| (String::from_utf8_lossy(h.name).to_ascii_lowercase(), String::from_utf8_lossy(h.value).into_owned()))
                .collect(),
            body: stdout[head_len..].to_vec(),
        }),
        Ok(Status::Partial) => Err("Layer7 invalid response: the FastCGI head is not complete".into()),
        Err(e) => Err(format!("Layer7 invalid response: {e}")),
    }
}
