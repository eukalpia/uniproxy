//! The tasks of a `peers` section: the copy of the stick tables, the connections out, the
//! connections in, the sessions that run on them, and the handover to a new process.
//!
//! A session never waits for a slow peer to read: the frames go out in small batches, and what
//! is not sent yet stays in the stick table's log, where it is coalesced per key. Memory does not
//! grow with a peer that is gone.

use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_peers::timing::reconnect_delay_ms;
use uniproxy_peers::{Role, Session};
use uniproxy_rt::{self as rt, LocalAccept, TcpStream, note};
use uniproxy_tls::{Conn, ServerName, TlsClientStream, TlsStream};

use super::hub::Hub;
use super::seats::Seat;

/// How often a session runs its timers, and the local copy is compared with the stick tables.
const TICK: Duration = Duration::from_millis(100);
/// Bytes that are sent at once.
const BATCH: usize = 16 * 1024;
/// Local updates copied into the table of a session in one batch.
const PUSH_BATCH: usize = 256;
/// Time for a connection to a peer to be made.
const CONNECT: Duration = Duration::from_secs(5);
/// Most time the old process spends teaching the new one, when the stop does not say otherwise.
pub(super) const TEACH: Duration = Duration::from_secs(5);
/// Time for the new process to answer the hello of a handover. Nobody answers when there is no
/// new process (the master keeps the port open), and then the stop must not wait for the teaching.
const HANDOVER_HELLO: Duration = Duration::from_millis(500);
/// The same for its TLS handshake, which costs a busy machine more.
const HANDOVER_TLS: Duration = Duration::from_secs(1);

/// Copies local updates into the sessions' tables, for ever. A batch of updates is copied per
/// turn, and the thread goes on with its other tasks between batches.
pub(super) async fn bridge(hub: Rc<Hub>) {
    loop {
        rt::sleep(TICK).await;
        let now = hub.now();
        for m in &hub.mirrors {
            while m.push_local(now, now, PUSH_BATCH) {
                rt::yield_now().await;
            }
        }
        hub.publish_if_due();
    }
}

/// Keeps a session open to the member `name`, and opens it again after a delay when it ends. The
/// address is looked up at each attempt: a member given by a host name may have moved.
pub(super) async fn connect(hub: Rc<Hub>, name: String) {
    loop {
        if rt::shutdown_requested() {
            return;
        }
        if !hub.has_live(&name)
            && let Some((addrs, host)) = hub.addresses(&name)
            && let Some((addr, tcp)) = connect_first(&addrs).await
            && let Some(conn) = dial(&hub, tcp, addr, host.as_deref()).await
            && let Some((mut s, serial)) = hub.session(Role::Connect, &name, false, false)
        {
            run(&hub, &conn, &mut s, serial, None).await;
        }
        rt::sleep(Duration::from_millis(reconnect_delay_ms(random()))).await;
    }
}

/// The first of `addrs` that accepts a connection, with the connection.
async fn connect_first(addrs: &[SocketAddr]) -> Option<(SocketAddr, TcpStream)> {
    for &addr in addrs {
        if let Ok(Ok(tcp)) = rt::timeout(CONNECT, TcpStream::connect(addr)).await {
            return Some((addr, tcp));
        }
    }
    None
}

/// Takes the connections of the peers that connect to us, and of this machine when it teaches.
/// Stops taking them at shutdown, and says so with `accept_closed`.
pub(super) async fn accept(hub: Rc<Hub>, from: LocalAccept) {
    while let Some((tcp, peer)) = from.accept_until_shutdown().await {
        // Refused before anything is read: the socket is closed here.
        if !hub.may_connect(peer.ip()) {
            hub.refused(peer.ip());
            continue;
        }
        // Without a place it is closed at once: a stranger does not get a session to hold.
        let Some(seat) = hub.seat(peer.ip()) else { continue };
        let hub = hub.clone();
        rt::spawn(async move {
            let _slot = Slot(hub.clone(), seat);
            let Some(conn) = answer(&hub, tcp).await else { return };
            // With TLS the certificate says who the peer is; without it, the address does.
            // With `any_name` the certificate is only checked by the CA: the address decides, as
            // it does without TLS.
            let names = hub.tls.as_ref().filter(|t| !t.any_name).map(|_| identity_of(&conn));
            let allow_self = match &names {
                Some(n) => n.iter().any(|name| name.eq_ignore_ascii_case(&hub.local)),
                None => hub.is_self(peer.ip()),
            };
            if let Some((s, serial)) = hub.session(Role::Accept, &hub.local, allow_self, false) {
                let mut s = match names {
                    Some(n) => s.with_certificate_names(n),
                    None => {
                        peer.ip().into_iter().for_each(|ip| hub.comes_from(serial, ip));
                        s
                    }
                };
                run(&hub, &conn, &mut s, serial, None).await;
            }
        });
    }
    hub.accept_closed.set(true);
}

/// At shutdown, the old process hands its tables to the new one: it connects to its own address,
/// which the new process accepts, and teaches every table in full. It waits for the confirmation,
/// at most `budget`, and then closes. Nothing is sent when nobody answers.
pub(super) async fn handover(hub: Rc<Hub>, addr: SocketAddr, budget: Duration) {
    let _alive = rt::AcceptLoop::enter();
    rt::wait_shutdown().await;
    let until = Instant::now() + budget;
    // The accept loop stops first: our own connection must not come back to us.
    while !hub.accept_closed.get() && Instant::now() < until {
        rt::sleep(Duration::from_millis(5)).await;
    }
    if !hub.accept_closed.get() {
        return;
    }
    let Ok(Ok(tcp)) = rt::timeout(budget, TcpStream::connect(addr)).await else {
        return;
    };
    let Ok(Some(conn)) = rt::timeout(HANDOVER_TLS.min(budget), dial(&hub, tcp, addr, None)).await else {
        return;
    };
    let Some((mut s, serial)) = hub.session(Role::Connect, &hub.local, true, true) else {
        return;
    };
    let hello = Instant::now() + HANDOVER_HELLO;
    run(&hub, &conn, &mut s, serial, Some((until, hello))).await;
}

/// The connection to `addr` as the section wants it: plain, or TLS with the name of the address.
/// `None` if the TLS handshake fails or times out.
async fn dial(hub: &Hub, tcp: TcpStream, addr: SocketAddr, host: Option<&str>) -> Option<Conn> {
    let Some(tls) = &hub.tls else {
        return Some(Conn::Plain(tcp));
    };
    // The certificate of a member given by a name must carry that name.
    let name = ServerName::try_from(host.map_or_else(|| addr.ip().to_string(), str::to_owned)).ok()?;
    let s = rt::timeout(CONNECT, TlsClientStream::connect(tcp, name, tls.client.clone())).await.ok()?.ok()?;
    Some(Conn::TlsClient(s))
}

/// The connection an accepted socket becomes: plain, or TLS with the client certificate required.
async fn answer(hub: &Hub, tcp: TcpStream) -> Option<Conn> {
    let Some(tls) = &hub.tls else {
        return Some(Conn::Plain(tcp));
    };
    TlsStream::accept(tcp, tls.server.clone(), CONNECT).await.ok().map(Conn::Tls)
}

/// The names of the certificate that the client showed, none without one.
fn identity_of(conn: &Conn) -> Vec<String> {
    match conn {
        Conn::Tls(s) => s
            .peer_cert_der()
            .map_or_else(Vec::new, |c| uniproxy_peers::identity::certificate_names(c.as_ref())),
        _ => Vec::new(),
    }
}

/// Gives the slot of an accepted connection back when its task ends.
struct Slot(Rc<Hub>, Seat);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.leave(self.1);
    }
}

/// Drives one session over one connection until it ends. A teacher (`teach_until` set) ends when
/// the peer has confirmed the last table, or at its deadline. Any other session ends at shutdown,
/// or when a newer session with the same member replaced it.
///
/// Reading and the timers go on while a batch of frames is sent: two sides that teach each other
/// at the same moment do not wait for one another, and a peer that reads nothing is noticed.
async fn run(hub: &Hub, conn: &Conn, s: &mut Session, serial: u64, teach: Option<(Instant, Instant)>) {
    let mut taught = false;
    let mut reported = Instant::now();
    let (mut sending, mut receiving) = (None, None);
    loop {
        if s.is_closed() {
            break;
        }
        match teach {
            Some((until, hello)) => {
                if !s.is_established() && Instant::now() >= hello {
                    s.close();
                    break;
                }
                if s.is_teaching() {
                    taught = true;
                } else if taught {
                    note!("peers {}: the old process taught its tables to the new one", hub.name);
                    break;
                }
                if Instant::now() >= until {
                    s.close();
                    break;
                }
            }
            None => {
                if hub.superseded(s.remote_name(), serial) {
                    hub.collided(s.remote_name());
                    s.close();
                    break;
                }
                if rt::shutdown_requested() {
                    s.close();
                    break;
                }
            }
        }
        let events = s.on_tick(hub.now());
        hub.handle(s, serial, events);
        hub.tick_ask(s, serial);
        if reported.elapsed() >= Duration::from_secs(1) {
            hub.report(s, serial);
            reported = Instant::now();
        }
        if s.is_closed() {
            break;
        }
        if sending.is_none() {
            let batch = frames(hub, s);
            if batch.is_empty() && s.more_work() {
                // The sender passed over its budget of entries: the others get the thread, and
                // the next frames go out without waiting for anything from the network.
                rt::yield_now().await;
                continue;
            }
            sending = (!batch.is_empty()).then(|| Box::pin(conn.send_all(Buf::from_vec(batch))));
        }
        let arriving = receiving.get_or_insert_with(|| Box::pin(conn.recv(rt::buf_pool().get())));
        let (mut sent, mut got) = (None, None);
        // Both are asked each time, so that neither starves the other.
        let either = std::future::poll_fn(|cx| {
            if let Some(Poll::Ready((r, _))) = sending.as_mut().map(|f| f.as_mut().poll(cx)) {
                sent = Some(r);
            }
            if let Poll::Ready(r) = arriving.as_mut().poll(cx) {
                got = Some(r);
            }
            if sent.is_some() || got.is_some() { Poll::Ready(()) } else { Poll::Pending }
        });
        let _ = rt::timeout(TICK, either).await;
        if let Some(r) = sent {
            sending = None;
            if r.is_err() {
                s.close();
            }
        }
        if let Some((r, buf)) = got {
            receiving = None;
            if matches!(r, Ok(n) if n > 0) {
                receive(hub, s, serial, buf.as_slice());
            } else {
                s.close();
            }
        }
        // The other tasks of this thread get their turn.
        rt::yield_now().await;
    }
    // What closing the session queued (its `Closed` event) is taken here: it is the only way
    // `show peers` learns that the member went away.
    let rest = s.on_tick(hub.now());
    hub.handle(s, serial, rest);
    hub.report(s, serial);
    hub.ended(s.remote_name(), serial);
}

/// What has come from the peer.
pub(super) fn receive(hub: &Hub, s: &mut Session, serial: u64, data: &[u8]) {
    if !s.is_established() {
        s.set_kept_peers(hub.kept_from(serial));
    }
    let events = s.feed(data);
    hub.handle(s, serial, events);
}

/// The next frames of the session: about [`BATCH`] bytes, and no more frames than the section sends at once.
pub(super) fn frames(hub: &Hub, s: &mut Session) -> Vec<u8> {
    s.set_up_to_date(hub.is_up_to_date(s.remote_name()));
    let mut batch = Vec::new();
    for _ in 0..hub.max_frames.max(1) {
        let Some(frame) = s.poll_output() else { break };
        batch.extend_from_slice(&frame);
        if batch.len() >= BATCH {
            break;
        }
    }
    batch
}

/// Random bits for the reconnect delay. Not for anything that needs unpredictability.
fn random() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u32
}
