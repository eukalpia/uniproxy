//! Admin endpoint: `/metrics` (Prometheus), `/stats.json`, `/stats.csv`, `/healthz`.
//!
//! Read-only and unauthenticated (like HAProxy's stats socket on localhost): bind it to
//! a loopback or internal address. Runs on one thread; a snapshot sums every thread's
//! counters, which never touches the request hot path.

use std::sync::Arc;

use uniproxy_buf::Buf;
use uniproxy_h1::{Header, Limits, Method, Status, parse_request};
use uniproxy_rt::{self as rt, TcpListener, TcpStream};

use crate::HttpService;
use crate::io::read_head;

/// Serves the admin endpoint on `l` until accepting fails.
pub async fn serve_admin(l: TcpListener, svc: Arc<HttpService>) {
    while let Ok((s, _)) = l.accept().await {
        let svc = svc.clone();
        rt::spawn(async move { answer(s, &svc).await });
    }
}

async fn answer(s: TcpStream, svc: &HttpService) {
    let mut buf = Some(rt::buf_pool().get());
    let Ok(n) = read_head(&s, &mut buf, 8 * 1024, std::time::Duration::from_secs(5)).await else { return };
    let data = &buf.as_ref().expect("buffer").as_slice()[..n];
    let mut hs = [Header::default(); 32];
    let (status, ctype, body) = match parse_request(data, &Limits::default(), &mut hs) {
        Ok(Status::Complete { value: req, .. }) if req.method == Method::Get => {
            let path = req.target.split(|&b| b == b'?').next().unwrap_or(b"");
            match path {
                b"/metrics" => {
                    svc.sync_health();
                    let mut out = String::new();
                    svc.stats().snapshot(svc.stats().now_ms()).prometheus(&mut out);
                    (200, "text/plain; version=0.0.4; charset=utf-8", out)
                }
                b"/stats.json" => {
                    svc.sync_health();
                    (200, "application/json", svc.stats().snapshot(svc.stats().now_ms()).to_json())
                }
                b"/stats.csv" => {
                    svc.sync_health();
                    (200, "text/csv; charset=utf-8", svc.stats().snapshot(svc.stats().now_ms()).csv())
                }
                b"/healthz" => (200, "text/plain; charset=utf-8", "ok\n".to_string()),
                _ => (404, "text/plain; charset=utf-8", "not found\n".to_string()),
            }
        }
        Ok(Status::Complete { .. }) => (405, "text/plain; charset=utf-8", "only GET\n".to_string()),
        _ => (400, "text/plain; charset=utf-8", "bad request\n".to_string()),
    };
    let head = format!(
        "HTTP/1.1 {status} {}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n",
        if status == 200 { "OK" } else { "Error" },
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body.as_bytes());
    let _ = s.send_all(Buf::from_vec(out)).await;
}
