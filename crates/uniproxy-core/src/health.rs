//! Active health checks: TCP connect, or an HTTP request (HAProxy `option httpchk`).
//!
//! One task per server, all on the thread that calls [`run_tcp_checks`]. A check is a
//! TCP connect within `timeout` — plus, with `http_path`, a `GET` whose status must be
//! 2xx or 3xx (HAProxy's default `http-check expect`); the server flips DOWN after `fall` consecutive failures
//! and UP after `rise` consecutive successes (HAProxy's `inter`/`rise`/`fall`). Servers
//! start UP. Start times are spread over one interval so checks of a large pool do not
//! go out in one burst.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_rt::{self as rt, AsyncStream};

use crate::lb::{Pool, Server};

/// Check timing and thresholds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckParams {
    pub every: Duration,
    pub timeout: Duration,
    pub rise: u32,
    pub fall: u32,
    /// `Some(path)`: HTTP check instead of a bare TCP connect.
    pub http_path: Option<std::sync::Arc<str>>,
}

impl From<&uniproxy_config::model::HealthCheck> for CheckParams {
    fn from(h: &uniproxy_config::model::HealthCheck) -> Self {
        CheckParams {
            every: h.every,
            timeout: h.timeout,
            rise: h.rise,
            fall: h.fall,
            http_path: h.path.as_deref().map(Into::into),
        }
    }
}

/// Runs checks for every server of `pool` forever. Spawn it with `rt::spawn`.
pub async fn run_tcp_checks(pool: Arc<Pool>, params: CheckParams) {
    let n = pool.servers().len().max(1) as u32;
    for (i, server) in pool.servers().iter().enumerate() {
        let (server, params) = (server.clone(), params.clone());
        let delay = params.every * i as u32 / n;
        rt::spawn(async move {
            rt::sleep(delay).await;
            check_loop(server, params).await;
        });
    }
}

async fn check_loop(server: Arc<Server>, p: CheckParams) {
    let mut ok_streak = 0u32;
    let mut fail_streak = 0u32;
    loop {
        let started = rt::now();
        if !server.checks_enabled() {
            // Disabled checks (runtime API) or maintenance: keep the last state.
            rt::sleep_until(started + p.every).await;
            continue;
        }
        // Boxed: the connect/TLS state is large (about 5 KiB) and lives only during a check;
        // inline it would stay in every sleeping task (one per server, 500 sites = 2.5 MB).
        match Box::pin(check_once(&server, &p)).await {
            Ok(()) => {
                fail_streak = 0;
                ok_streak = ok_streak.saturating_add(1);
                if !server.is_up() && ok_streak >= p.rise {
                    server.set_up(true);
                    eprintln!("uniproxy: server {} UP", server.addr);
                }
            }
            Err(why) => {
                ok_streak = 0;
                fail_streak = fail_streak.saturating_add(1);
                if server.is_up() && fail_streak >= p.fall {
                    server.set_up(false);
                    eprintln!("uniproxy: server {} DOWN ({why})", server.addr);
                }
            }
        }
        // Fixed cadence: a slow check does not push the next one later.
        rt::sleep_until(started + p.every).await;
    }
}

async fn check_once(server: &Server, p: &CheckParams) -> Result<(), String> {
    let timeout = p.timeout;
    // With TLS the handshake (and certificate check) is part of the check (HAProxy check-ssl).
    let conn = crate::upstream::connect(server.addr, server.tls.as_ref(), timeout)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let Some(path) = &p.http_path else { return Ok(()) };
    // Host: the TLS name when there is one (virtual-hosted TLS backends), else the address.
    let host = match server.tls.as_ref().map(|t| &t.name) {
        Some(uniproxy_tls::ServerName::DnsName(n)) => n.as_ref().to_string(),
        _ => server.addr.to_string(),
    };
    let req = format!("GET {path} HTTP/1.1\r\nhost: {host}\r\nuser-agent: uniproxy-check\r\nconnection: close\r\n\r\n");
    match rt::timeout(timeout, http_status(&conn, req.into_bytes())).await {
        Ok(Ok(code)) if (200..400).contains(&code) => Ok(()),
        Ok(Ok(code)) => Err(format!("http: status {code}")),
        Ok(Err(e)) => Err(format!("http: {e}")),
        Err(_) => Err(format!("http: no response within {timeout:?}")),
    }
}

/// Sends `req` and reads just enough of the reply to get the status code.
async fn http_status<S: AsyncStream>(conn: &S, req: Vec<u8>) -> Result<u16, String> {
    conn.send_all(uniproxy_buf::Buf::from_vec(req)).await.0.map_err(|e| e.to_string())?;
    let mut buf = rt::buf_pool().get();
    loop {
        let (r, b) = conn.recv(buf).await;
        buf = b;
        match r {
            Ok(0) => return Err("closed before the status line".into()),
            Ok(_) => {}
            Err(e) => return Err(e.to_string()),
        }
        let data = buf.as_slice();
        if data.len() >= 12 {
            // "HTTP/1.x NNN"
            if !data.starts_with(b"HTTP/1.") || data[8] != b' ' {
                return Err("not an HTTP response".into());
            }
            return std::str::from_utf8(&data[9..12])
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| "bad status code".into());
        }
        if buf.spare_mut().is_empty() {
            return Err("status line too long".into());
        }
    }
}
