//! Socket management for one SPOP connection inside an engine thread.
//!
//! Each connection runs on the engine's single-threaded runtime: one reader task owns an `Rc` of
//! the socket and forwards raw chunks to the engine loop (never dropping an active `recv`), while
//! one writer task drains complete framed messages from a channel. All [`ClientSession`] state
//! stays in the engine loop without locks.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::ToSocketAddrs;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_config::model::Address;
use uniproxy_rt as rt;
use uniproxy_spoe::ClientSession;

use super::engine::{EngineMsg, PendingCall};

/// Per-thread table mapping connection ids to live socket handles so the engine loop can abort
/// a stalled handshake or close a dead peer immediately.
pub(crate) type SocketHandles = Rc<RefCell<HashMap<u64, rt::Handle>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnState {
    /// TCP/Unix connect in progress.
    Connecting { deadline: Instant },
    /// Connected and HAPROXY-HELLO sent; waiting for AGENT-HELLO.
    Handshaking { deadline: Instant },
    /// Handshake completed; NOTIFY and ACK may flow.
    Ready { pipelining: bool, max_outstanding: usize },
}

pub(crate) struct Conn {
    pub(crate) id: u64,
    pub(crate) server: usize,
    pub(crate) state: ConnState,
    pub(crate) session: ClientSession,
    pub(crate) write_tx: Option<rt::Sender<Vec<u8>>>,
    pub(crate) in_flight: HashMap<(u64, u64), PendingCall>,
    pub(crate) idle_since: Option<Instant>,
    /// Consecutive processing timeouts without an intervening ACK on this connection.
    pub(crate) consec_timeouts: u32,
}

impl Conn {
    /// Maximum frames this connection can hold in flight right now.
    pub(crate) fn capacity(&self) -> usize {
        match self.state {
            ConnState::Ready { pipelining: true, max_outstanding } => max_outstanding,
            ConnState::Ready { pipelining: false, .. } => 1,
            ConnState::Connecting { .. } | ConnState::Handshaking { .. } => 0,
        }
    }

    /// Whether this connection is `Ready` and has room for at least one more NOTIFY.
    pub(crate) fn has_room(&self) -> bool {
        matches!(self.state, ConnState::Ready { .. }) && self.in_flight.len() < self.capacity()
    }

    /// Queues raw frame bytes onto the writer task, if still attached.
    pub(crate) fn send_raw(&self, bytes: Vec<u8>) {
        if !bytes.is_empty()
            && let Some(tx) = &self.write_tx
        {
            tx.send(bytes);
        }
    }

    /// Sends any pending outbound bytes (HELLO or error DISCONNECT) queued in `ClientSession`.
    pub(crate) fn flush_outbound(&mut self) {
        let out = self.session.take_outbound();
        self.send_raw(out);
    }
}

/// Resolves a configured `Address` to a concrete `Addr` without blocking the runtime thread.
pub(crate) async fn resolve_address(addr: &Address) -> io::Result<Addr> {
    match addr {
        Address::Ip(sa) => Ok(Addr::Ip(*sa)),
        Address::Unix(u) => Ok(Addr::Unix(*u)),
        Address::Name { host, port } => {
            let target = (host.clone(), *port);
            let resolved = rt::aside(move || target.to_socket_addrs().map(|mut it| it.next()))
                .await
                .ok_or_else(|| io::Error::other("resolver worker unavailable"))??;
            resolved.map(Addr::Ip).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "address resolved to nothing"))
        }
        Address::Any { port } => Ok(Addr::Ip(([127, 0, 0, 1], *port).into())),
    }
}

/// Spawns the connect, writer, and reader tasks for one SPOP connection on the current thread.
pub(crate) fn spawn_connection(
    conn_id: u64,
    address: Address,
    hello_bytes: Vec<u8>,
    hello_timeout: Duration,
    engine_tx: rt::Sender<EngineMsg>,
    handles: SocketHandles,
) {
    rt::spawn(async move {
        let connect_fut = async {
            let addr = resolve_address(&address).await?;
            rt::TcpStream::connect(addr).await
        };
        let stream = match rt::timeout(hello_timeout, connect_fut).await {
            Ok(Ok(stream)) => Rc::new(stream),
            Ok(Err(_)) => {
                engine_tx.send(EngineMsg::ConnectFailed { conn_id, timed_out: false });
                return;
            }
            Err(_) => {
                engine_tx.send(EngineMsg::ConnectFailed { conn_id, timed_out: true });
                return;
            }
        };

        let handle = stream.handle();
        handles.borrow_mut().insert(conn_id, handle);

        let (write_tx, write_rx) = rt::channel::<Vec<u8>>();
        if !hello_bytes.is_empty() {
            write_tx.send(hello_bytes);
        }

        // Dedicated writer task so pipelined sends never block reading ACKs.
        let writer_stream = Rc::clone(&stream);
        rt::spawn(async move {
            while let Some(bytes) = write_rx.recv().await {
                if writer_stream.send_all(Buf::from_vec(bytes)).await.0.is_err() {
                    break;
                }
            }
            // Dropping `write_tx` (idle close or protocol disconnect) closes the socket once
            // queued DISCONNECT frames have been flushed.
            writer_stream.handle().end();
        });

        engine_tx.send(EngineMsg::Connected { conn_id, write_tx });

        // Dedicated reader loop: never dropped mid-recv, exits cleanly on EOF or `handle.end()`.
        loop {
            let (res, buf) = stream.recv(rt::buf_pool().get()).await;
            match res {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    engine_tx.send(EngineMsg::Data {
                        conn_id,
                        bytes: buf.as_slice().to_vec(),
                    });
                }
            }
        }
        // Nothing will be answered any more: whatever is still being written goes with it.
        if let Some(handle) = handles.borrow_mut().remove(&conn_id) {
            handle.end();
        }
        engine_tx.send(EngineMsg::Eof { conn_id });
    });
}
