//! Active TCP health checks.
//!
//! One task per server, all on the thread that calls [`run_tcp_checks`]. A check is a
//! TCP connect within `timeout`; the server flips DOWN after `fall` consecutive failures
//! and UP after `rise` consecutive successes (HAProxy's `inter`/`rise`/`fall`). Servers
//! start UP. Start times are spread over one interval so checks of a large pool do not
//! go out in one burst.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_rt::{self as rt, TcpStream};

use crate::lb::{Pool, Server};

/// Check timing and thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckParams {
    pub every: Duration,
    pub timeout: Duration,
    pub rise: u32,
    pub fall: u32,
}

impl From<&uniproxy_config::model::HealthCheck> for CheckParams {
    fn from(h: &uniproxy_config::model::HealthCheck) -> Self {
        CheckParams { every: h.every, timeout: h.timeout, rise: h.rise, fall: h.fall }
    }
}

/// Runs checks for every server of `pool` forever. Spawn it with `rt::spawn`.
pub async fn run_tcp_checks(pool: Arc<Pool>, params: CheckParams) {
    let n = pool.servers().len().max(1) as u32;
    for (i, server) in pool.servers().iter().enumerate() {
        let server = server.clone();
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
        match check_once(&server, p.timeout).await {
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

async fn check_once(server: &Server, timeout: Duration) -> Result<(), String> {
    match rt::timeout(timeout, TcpStream::connect(server.addr)).await {
        Ok(Ok(_conn)) => Ok(()),
        Ok(Err(e)) => Err(format!("connect: {e}")),
        Err(_) => Err(format!("connect: timeout after {timeout:?}")),
    }
}
