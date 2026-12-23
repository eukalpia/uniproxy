//! L4 (TCP) proxying: accept, optional PROXY header in, pick a server with retries,
//! optional PROXY header out, then forward bytes both ways.

use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_config::model::ProxyProtocol;
use uniproxy_rt::{self as rt, LocalAccept, TcpStream};

use crate::announce::Client;
use crate::gate::Gate;
use crate::lb::{Lease, PickError, Picker, in_line};
use crate::meter::Meter;
use crate::pipe::{End, Way, pipe};
use crate::proxy_protocol::{self, ProxyHeader, ProxyInfo};
use crate::visit::{Journal, Reported};

/// PROXY protocol version sent to servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendProxy {
    Off,
    V1,
    V2,
}

impl From<ProxyProtocol> for SendProxy {
    fn from(p: ProxyProtocol) -> SendProxy {
        match p {
            ProxyProtocol::Off => SendProxy::Off,
            ProxyProtocol::V1 => SendProxy::V1,
            ProxyProtocol::V2 => SendProxy::V2,
        }
    }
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
    /// The frontend: its limit on connections, and whether it accepts at all.
    pub gate: Arc<Gate>,
    /// Time allowed for the client's PROXY header to arrive.
    pub proxy_header_timeout: Duration,
    /// `tcp_request` rules of the listener.
    pub rules: Option<std::sync::Arc<crate::tcp_rules::TcpRules>>,
    /// Options of the connections to servers (keep-alive, linger, `source`, TFO).
    pub server_opts: uniproxy_rt::StreamOpts,
}

/// Accept loop of one listener on the current thread. Runs until accepting fails
/// for good (listener closed). `journal` is told about every client that was not turned away by
/// a `connection` rule.
pub async fn serve(accept: LocalAccept, picker: Picker, cfg: Rc<TcpProxyConfig>, meter: Meter, journal: Option<Journal>) {
    let picker = Rc::new(picker);
    let _alive = rt::AcceptLoop::enter();
    while let Some(Ok((client, peer))) = accept.accept_until_shutdown().await {
        let place = cfg.gate.enter().await;
        let (picker, cfg, meter, journal) = (picker.clone(), cfg.clone(), meter.clone(), journal.clone());
        rt::spawn(async move {
            let (_place, _connected) = (place, meter.connected());
            let visit = Reported::new(peer, client.local_addr().ok(), journal);
            handle(client, visit, &picker, &cfg, &meter).await;
        });
    }
}

async fn handle(client: TcpStream, mut visit: Reported, picker: &Picker, cfg: &TcpProxyConfig, meter: &Meter) {
    // 0. `tcp-request connection` rules: before anything is read (HAProxy: before the PROXY
    //    header too, so they see the socket peer).
    if let Some(r) = &cfg.rules
        && !crate::tcp_rules::on_connection(r, visit.client, visit.local)
    {
        // Such rules are there to make a flood cheap: no line in the log either.
        visit.forget();
        meter.denied();
        return;
    }
    // 1. Who the client really is.
    let (origin, leftover) = if cfg.accept_proxy {
        match read_proxy_header(&client, cfg.proxy_header_timeout).await {
            Some(v) => v,
            None => {
                visit.end = "PR";
                meter.bad_client();
                return;
            }
        }
    } else {
        let Some(local) = visit.local else { return };
        (ProxyHeader { src: visit.client, dst: local }, None)
    };
    (visit.client, visit.local) = (origin.src, Some(origin.dst));
    if cfg.accept_proxy {
        visit.greeted = visit.since.elapsed();
    }

    // 2. `tcp-request session` and `content` rules, on the real client address; content
    //    rules may read the first bytes (they go to the server first).
    let mut data = leftover.as_ref().map(|b| b.as_slice().to_vec()).unwrap_or_default();
    if let Some(r) = &cfg.rules
        && !crate::tcp_rules::on_session_and_content(r, &client, origin.src, Some(origin.dst), &mut data, &mut visit.said).await
    {
        visit.end = "PR";
        meter.denied();
        return;
    }

    // 3. A server that accepts the connection.
    visit.queued = Some(visit.since.elapsed().saturating_sub(visit.greeted));
    let Some((server, lease, took)) = connect_with_retries(picker, &mut visit, cfg, meter).await else {
        return;
    };
    let session = meter.session(lease.index(), took);
    let moved = |way, n| {
        let sum = if way == Way::Up { &visit.up } else { &visit.down };
        sum.set(sum.get() + n);
        session.moved(way, n);
    };

    // 4. The bytes already read from the client.
    let read = data.len() as u64;
    if !crate::tcp_rules::send_head(&server, data).await {
        visit.end = server.fate().end("SD");
        return;
    }
    moved(Way::Up, read);

    // 5. Forward until done. `lease` keeps the server's active count until here.
    let end = pipe(&client, &server, cfg.idle_timeout, moved).await.end;
    drop(lease);
    visit.end = match end {
        End::Closed => "--",
        End::Idle => "cD",
        End::ClientLost => "CD",
        End::ServerLost => server.fate().end("SD"),
    };
}

/// Tries up to `1 + retries` servers, never the same server twice for one client. Also says how
/// long it took to connect.
async fn connect_with_retries(
    picker: &Picker,
    visit: &mut Reported,
    cfg: &TcpProxyConfig,
    meter: &Meter,
) -> Option<(crate::upstream::Upstream, Lease, Duration)> {
    let mut avoid: Vec<usize> = Vec::new();
    for attempt in 0..=cfg.retries {
        (visit.end, visit.retries) = ("KQ", attempt);
        let started = Instant::now();
        let mut ahead = 0;
        let pick = picker.pick_wait(visit.client.ip(), &avoid, cfg.queue_timeout);
        let picked = in_line(pick, || picker.pool().queued_for_any(), &mut ahead).await;
        visit.ahead = ahead;
        visit.queued = Some(visit.queued.unwrap_or_default() + started.elapsed());
        let lease = match picked {
            Ok(lease) => lease,
            Err(e) => {
                visit.end = if e == PickError::QueueTimeout { "sQ" } else { "SC" };
                return None;
            }
        };
        let server = lease.server();
        (visit.end, visit.server) = ("KC", Some(lease.index()));
        let started = Instant::now();
        let client = visit.local.map(|dst| Client { src: visit.client, dst });
        let connected = crate::upstream::connect_with(server, server.tls.as_ref(), client, cfg.connect_timeout, &cfg.server_opts).await;
        visit.connect = Some(visit.connect.unwrap_or_default() + started.elapsed());
        match connected {
            Ok(s) => {
                visit.end = "KD";
                return Some((s, lease, started.elapsed()));
            }
            Err(e) => {
                visit.end = if e.kind() == std::io::ErrorKind::TimedOut { "sC" } else { "SC" };
                server.unreachable(&e);
                meter.unreachable(lease.index(), attempt < cfg.retries);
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
