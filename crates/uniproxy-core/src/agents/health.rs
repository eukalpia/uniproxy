//! Periodic SPOP health checks (`option spop-check`) for an SPOE engine's servers.
//!
//! Each probe opens a fresh connection, sends `HAPROXY-HELLO` with `healthcheck: true`, expects
//! a valid `AGENT-HELLO` within `health.timeout`, and closes the connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use uniproxy_config::model::{Address, SpoeHealth};
use uniproxy_rt as rt;

use crate::health::pause_after;
use crate::health::protocols::{self, Protocol};

use super::conn::resolve_address;
use super::engine::EngineMsg;

pub(crate) fn spawn_health_checks(
    servers: Vec<Address>,
    health: SpoeHealth,
    engine_tx: rt::Sender<EngineMsg>,
    stopped: Arc<AtomicBool>,
) {
    for (idx, addr) in servers.into_iter().enumerate() {
        let tx = engine_tx.clone();
        let stopped = Arc::clone(&stopped);
        rt::spawn(async move {
            let what = format!("the health check of SPOE agent {addr}");
            let check = || async {
                while !stopped.load(Ordering::Acquire) {
                    let ok = probe_once(&addr, health.timeout).await;
                    if stopped.load(Ordering::Acquire) {
                        break;
                    }
                    tx.send(EngineMsg::Health { server: idx, ok });
                    rt::sleep(health.every).await;
                }
            };
            rt::keep_running(&what, pause_after(health.every), check).await;
        });
    }
}

async fn probe_once(address: &Address, timeout: std::time::Duration) -> bool {
    let work = async {
        let addr = resolve_address(address).await.map_err(|e| e.to_string())?;
        let stream = rt::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        protocols::run(&stream, &Protocol::Spop).await
    };
    matches!(rt::timeout(timeout, work).await, Ok(Ok(())))
}
