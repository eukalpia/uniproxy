//! L4 (TCP) proxying: accept, optional PROXY header in, pick a server with retries,
//! optional PROXY header out, then forward bytes both ways.

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, LocalAccept, TcpStream};

use crate::lb::{Lease, Picker};
use crate::pipe::pipe;
use crate::proxy_protocol::{self, ProxyHeader, ProxyInfo};

/// PROXY protocol version sent to servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendProxy {
    Off,
    V1,
    V2,
}

/// Settings of one TCP listener, as seen by one thread.
#[derive(Debug, Clone)]
pub struct TcpProxyConfig {
    pub connect_timeout: Duration,
    /// Wait for a free server when all are at `max_connections`.
    pub queue_timeout: Duration,
    pub idle_timeout: Duration,
    /// Extra attempts on other servers after a failed connect.
    pub retries: u32,
    /// Expect a PROXY protocol header from the client before anything else.
    pub accept_proxy: bool,
    pub send_proxy: SendProxy,
    /// Connections this thread may hold at once; extra ones are accepted and closed.
    pub max_connections: u32,
    /// Time allowed for the client's PROXY header to arrive.
    pub proxy_header_timeout: Duration,
    /// `tcp_request` rules of the listener.
    pub rules: Option<std::sync::Arc<crate::tcp_rules::TcpRules>>,
    /// Options of the connections to servers (keep-alive, linger, `source`, TFO).
    pub server_opts: uniproxy_rt::StreamOpts,
}

/// Accept loop of one listener on the current thread. Runs until accepting fails
/// for good (listener closed).
/// Open proxied TCP connections in the process, for graceful shutdown.
static LIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Open proxied TCP connections in the process (all listeners, all threads).
pub fn live_connections() -> usize {
    LIVE.load(std::sync::atomic::Ordering::Acquire)
}

pub async fn serve(accept: LocalAccept, picker: Picker, cfg: Rc<TcpProxyConfig>) {
    let picker = Rc::new(picker);
    let live = Rc::new(Cell::new(0u32));
    let _alive = rt::AcceptLoop::enter();
    loop {
        // At the limit: stop accepting; clients wait in the kernel backlog (as in HAProxy)
        // and are taken as soon as a connection ends.
        while live.get() >= cfg.max_connections || rt::overload::level() == rt::overload::Level::Overload {
            if rt::shutdown_requested() {
                break; // past any limit: connections already accepted are served, not dropped
            }
            rt::sleep(Duration::from_millis(10)).await;
        }
        let (client, peer) = match accept.accept_until_shutdown().await {
            Some(Ok(v)) => v,
            _ => return, // closed, or graceful shutdown: stop accepting
        };
        live.set(live.get() + 1);
        LIVE.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let (picker, cfg, live) = (picker.clone(), cfg.clone(), live.clone());
        rt::spawn(async move {
            handle(client, peer, &picker, &cfg).await;
            live.set(live.get() - 1);
            LIVE.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        });
    }
}

async fn handle(client: TcpStream, peer: SocketAddr, picker: &Picker, cfg: &TcpProxyConfig) {
    // 0. `tcp-request connection` rules: before anything is read (HAProxy: before the PROXY
    //    header too, so they see the socket peer).
    if let Some(r) = &cfg.rules
        && !crate::tcp_rules::on_connection(r, peer, client.local_addr().ok())
    {
        return;
    }
    // 1. Who the client really is.
    let (origin, leftover) = if cfg.accept_proxy {
        match read_proxy_header(&client, cfg.proxy_header_timeout).await {
            Some(v) => v,
            None => return,
        }
    } else {
        let Ok(local) = client.local_addr() else { return };
        (ProxyHeader { src: peer, dst: local }, None)
    };

    // 2. `tcp-request session` and `content` rules, on the real client address; content
    //    rules may read the first bytes (they go to the server first).
    let mut data = leftover.as_ref().map(|b| b.as_slice().to_vec()).unwrap_or_default();
    if let Some(r) = &cfg.rules
        && !crate::tcp_rules::on_session_and_content(r, &client, origin.src, Some(origin.dst), &mut data).await
    {
        return;
    }

    // 3. A server that accepts the connection.
    let Some((server, _lease)) = connect_with_retries(picker, origin.src, cfg).await else {
        return;
    };

    // 4. PROXY header, then the bytes already read from the client.
    let mut head = Vec::new();
    match cfg.send_proxy {
        SendProxy::Off => {}
        SendProxy::V1 => proxy_protocol::encode_v1(&origin, &mut head),
        SendProxy::V2 => proxy_protocol::encode_v2(&origin, &mut head),
    }
    head.extend_from_slice(&data);
    if !crate::tcp_rules::send_head(&server, head).await {
        return;
    }

    // 4. Forward until done. `_lease` keeps the server's active count until here.
    pipe(&client, &server, cfg.idle_timeout).await;
}

/// Tries up to `1 + retries` servers, never the same server twice for one client.
async fn connect_with_retries(
    picker: &Picker,
    client: SocketAddr,
    cfg: &TcpProxyConfig,
) -> Option<(crate::upstream::Upstream, Lease)> {
    let mut avoid: Vec<usize> = Vec::new();
    for _ in 0..=cfg.retries {
        let lease = picker.pick_wait(client.ip(), &avoid, cfg.queue_timeout).await.ok()?;
        let server = lease.server();
        match crate::upstream::connect_with(server, server.tls.as_ref(), cfg.connect_timeout, &cfg.server_opts).await {
            Ok(s) => return Some((s, lease)),
            Err(e) => {
                server.unreachable(&e);
                avoid.push(lease.index());
            }
        }
    }
    None
}

/// Reads the client's PROXY header. Returns the addresses it carries (or the socket's
/// own for `LOCAL`) and any bytes that arrived after it. `None`: garbage, timeout or EOF.
async fn read_proxy_header(client: &TcpStream, limit: Duration) -> Option<(ProxyHeader, Option<Buf>)> {
    let fut = async {
        let mut buf = rt::buf_pool().get();
        loop {
            let (r, b) = client.recv(buf).await;
            buf = b;
            match r {
                Ok(n) if n > 0 => {}
                _ => return None,
            }
            match proxy_protocol::parse(buf.as_slice()) {
                Ok(None) => continue, // valid prefix; the header fits in one buffer by spec
                Ok(Some((info, len))) => {
                    let origin = match info {
                        ProxyInfo::Proxied(h) => h,
                        ProxyInfo::Local => ProxyHeader { src: client.peer_addr().ok()?, dst: client.local_addr().ok()? },
                    };
                    buf.advance(len);
                    let rest = (!buf.is_empty()).then_some(buf);
                    return Some((origin, rest));
                }
                Err(_) => return None,
            }
        }
    };
    rt::timeout(limit, fut).await.ok().flatten()
}
