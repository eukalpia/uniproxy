//! Admin endpoint: `/metrics` (Prometheus), `/stats.json`, `/stats.csv`, `/healthz`, the web
//! dashboard at `/ui` (`/` redirects there), and `POST /api` — the HAProxy runtime API
//! (stats-socket commands, `;`-separated, in the body).
//!
//! Reads are unauthenticated (like HAProxy's stats socket on localhost): bind it to a loopback
//! or internal address. Commands that change state need `api.token` in the config and
//! `Authorization: Bearer <token>`; without them the API runs at level `user` (show only).
//! Runs on one thread; a snapshot sums every thread's counters, off the request hot path.

use std::sync::Arc;

use uniproxy_buf::Buf;
use uniproxy_h1::{Header, Limits, Method, Status, parse_request};
use uniproxy_rt::{self as rt, LocalAccept, TcpStream};

use crate::HttpService;
use crate::io::read_head;

/// The dashboard: one page, its script and its style, embedded in the binary.
const UI_HTML: &str = include_str!("ui/index.html");
const UI_JS: &str = include_str!("ui/app.js");
const UI_CSS: &str = include_str!("ui/app.css");
/// Extra headers for the dashboard. The script comes from this origin only, nothing is
/// framed, and no referrer leaves the page. `Cache-Control: no-store` is on every reply.
const UI_HEADERS: &str = "content-security-policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nx-content-type-options: nosniff\r\nreferrer-policy: no-referrer\r\n";

/// Runtime API level for a request: admin with the right bearer token, else user (read-only).
fn level_of(svc: &HttpService, req: &uniproxy_h1::Request<'_, '_>) -> uniproxy_api::Level {
    let Some(token) = &svc.api_token else { return uniproxy_api::Level::User };
    let given = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(b"authorization"))
        .and_then(|h| h.value.strip_prefix(b"Bearer "));
    match given {
        Some(g) if constant_time_eq(g, token.as_bytes()) => uniproxy_api::Level::Admin,
        _ => uniproxy_api::Level::User,
    }
}

/// Equality whose time depends only on the lengths.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The command text: `Content-Length` bytes (at most 64 KiB), UTF-8.
async fn read_body(s: &TcpStream, buf: &mut Option<Buf>, req: &uniproxy_h1::Request<'_, '_>) -> Option<String> {
    let len: usize = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(b"content-length"))
        .and_then(|h| std::str::from_utf8(h.value).ok()?.trim().parse().ok())?;
    if len > 64 * 1024 {
        return None;
    }
    let mut body = buf.as_ref().expect("buffer").as_slice().to_vec();
    while body.len() < len {
        let b = buf.take().expect("buffer");
        let mut b = b;
        b.clear();
        let fut = s.recv(b);
        let (r, b) = rt::timeout(std::time::Duration::from_secs(5), fut).await.ok()?;
        *buf = Some(b);
        match r {
            Ok(n) if n > 0 => body.extend_from_slice(buf.as_ref().expect("buffer").as_slice()),
            _ => return None,
        }
    }
    body.truncate(len);
    String::from_utf8(body).ok()
}

/// Serves the admin endpoint until accepting fails.
pub async fn serve_admin(accept: impl Into<LocalAccept>, svc: Arc<HttpService>) {
    let accept: LocalAccept = accept.into();
    while let Ok((s, _)) = accept.accept().await {
        let svc = svc.clone();
        rt::spawn(async move { answer(s, &svc).await });
    }
}

async fn answer(s: TcpStream, svc: &HttpService) {
    let mut buf = Some(rt::buf_pool().get());
    let Ok(n) = read_head(&s, &mut buf, 8 * 1024, std::time::Duration::from_secs(5)).await else { return };
    let data = buf.as_ref().expect("buffer").as_slice()[..n].to_vec();
    buf.as_mut().expect("buffer").advance(n);
    let mut hs = [Header::default(); 32];
    // Each reply: status, content type, body, and extra header lines (each ending in CRLF).
    let (status, ctype, body, extra) = match parse_request(&data, &Limits::default(), &mut hs) {
        Ok(Status::Complete { value: req, .. }) if req.method == Method::Post && req.target == b"/api" => {
            match read_body(&s, &mut buf, &req).await {
                Some(cmds) => {
                    let level = level_of(svc, &req);
                    let text = crate::api::Api::new(svc).run(&cmds, level);
                    (200, "text/plain; charset=utf-8", text, "")
                }
                None => (
                    400,
                    "text/plain; charset=utf-8",
                    "the command body must be UTF-8 text with a Content-Length up to 64 KiB\n"
                        .to_string(),
                    "",
                ),
            }
        }
        Ok(Status::Complete { value: req, .. }) if req.method == Method::Get => {
            let path = req.target.split(|&b| b == b'?').next().unwrap_or(b"");
            match path {
                b"/" => (
                    302,
                    "text/plain; charset=utf-8",
                    "found: /ui\n".to_string(),
                    "location: /ui\r\n",
                ),
                b"/ui" => (
                    200,
                    "text/html; charset=utf-8",
                    UI_HTML.to_string(),
                    UI_HEADERS,
                ),
                b"/ui/app.js" => (
                    200,
                    "text/javascript; charset=utf-8",
                    UI_JS.to_string(),
                    UI_HEADERS,
                ),
                b"/ui/app.css" => (
                    200,
                    "text/css; charset=utf-8",
                    UI_CSS.to_string(),
                    UI_HEADERS,
                ),
                b"/metrics" => {
                    svc.sync_health();
                    let mut out = String::new();
                    svc.stats()
                        .snapshot(svc.stats().now_ms())
                        .prometheus(&mut out);
                    (200, "text/plain; version=0.0.4; charset=utf-8", out, "")
                }
                b"/stats.json" => {
                    svc.sync_health();
                    (
                        200,
                        "application/json",
                        svc.stats().snapshot(svc.stats().now_ms()).to_json(),
                        "",
                    )
                }
                b"/stats.csv" => {
                    svc.sync_health();
                    (
                        200,
                        "text/csv; charset=utf-8",
                        svc.stats().snapshot(svc.stats().now_ms()).csv(),
                        "",
                    )
                }
                b"/healthz" => (200, "text/plain; charset=utf-8", "ok\n".to_string(), ""),
                _ => (
                    404,
                    "text/plain; charset=utf-8",
                    "not found\n".to_string(),
                    "",
                ),
            }
        }
        Ok(Status::Complete { .. }) => (
            405,
            "text/plain; charset=utf-8",
            "GET, or POST /api\n".to_string(),
            "",
        ),
        _ => (
            400,
            "text/plain; charset=utf-8",
            "bad request\n".to_string(),
            "",
        ),
    };
    let reason = match status {
        200 => "OK",
        302 => "Found",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\ncache-control: no-store\r\n{extra}connection: close\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body.as_bytes());
    let _ = s.send_all(Buf::from_vec(out)).await;
}
