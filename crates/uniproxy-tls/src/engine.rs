//! The TLS state machine shared by the server and client streams.
//!
//! # Concurrency design
//!
//! A TLS stream is used by two halves at once (the proxy's `pipe` reads one side and writes the
//! other). Three rules keep that safe on one thread:
//!
//! 1. **rustls state is never borrowed across an `.await`.** Every method that touches the
//!    `RefCell<rustls::Connection>` is synchronous and returns before any socket operation is
//!    awaited. A pending `recv` therefore cannot hold a borrow that a `send_all` needs.
//! 2. **Reading and writing use different socket operations.** The read path only issues TCP
//!    receives into the ciphertext in-buffer; the write path only issues TCP sends. The runtime
//!    keeps separate read and write queues per socket, so a pending receive does not stall a send
//!    and vice versa.
//! 3. **Ciphertext leaves through one ordered queue**, the one that rustls keeps. Only the holder
//!    of [`TxLock`] moves it to the socket, front to back: straight from where rustls encrypted
//!    it, all records with one system call, and only what the socket does not take goes through a
//!    buffer that can wait. `send_all` waits for the lock. `recv` never waits for it: if the lock
//!    is busy it leaves its replies in the queue, and the holder (which loops until the queue is
//!    empty) sends them.
//!
//! Only one `recv` may be in flight at a time (two readers would split the ciphertext stream);
//! a second concurrent `recv` fails with `InvalidInput`. `send_all` may be called concurrently.
//!
//! Dropping a `recv` or `send_all` future mid-operation abandons the connection: the ciphertext
//! read or written so far is gone and the stream cannot be resumed. Drop the stream instead.

use std::cell::{Cell, OnceCell, RefCell};
use std::io::{self, BufRead, IoSlice, Read, Write};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, UnixTime};
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, TcpStream};

use crate::early::Pending;
use crate::faults::Faults;
use crate::keylog::SessionKeys;
use crate::lock::TxLock;
use crate::presented::Presented;
use crate::tickets::Shown;
use crate::way::ClientChain;

/// The session a completed handshake negotiated, named as OpenSSL names it (HAProxy's
/// `ssl_fc_protocol`, `ssl_fc_cipher`, ... print these names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    /// `TLSv1.3` or `TLSv1.2`.
    pub protocol: &'static str,
    /// The cipher suite's OpenSSL name, for the suites rustls ships. `None` otherwise.
    pub cipher: Option<&'static str>,
    /// Symmetric key size in bits of the cipher, with `cipher`.
    pub key_bits: Option<u16>,
    /// The handshake resumed an earlier session (session ticket or ID).
    pub resumed: bool,
    /// The key exchange curve (`X25519`, `P-256`, `P-384`); `None` for a resumed session.
    pub curve: Option<&'static str>,
    /// What is wrong with the certificate of the client, which was let pass: now, or when the session began.
    pub faults: Faults,
}

/// OpenSSL name and key size of a rustls cipher suite. Only suites rustls ships are listed.
fn cipher_names(suite: rustls::CipherSuite) -> Option<(&'static str, u16)> {
    use rustls::CipherSuite as S;
    Some(match suite {
        S::TLS13_AES_128_GCM_SHA256 => ("TLS_AES_128_GCM_SHA256", 128),
        S::TLS13_AES_256_GCM_SHA384 => ("TLS_AES_256_GCM_SHA384", 256),
        S::TLS13_CHACHA20_POLY1305_SHA256 => ("TLS_CHACHA20_POLY1305_SHA256", 256),
        S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => ("ECDHE-ECDSA-AES128-GCM-SHA256", 128),
        S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => ("ECDHE-ECDSA-AES256-GCM-SHA384", 256),
        S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => ("ECDHE-ECDSA-CHACHA20-POLY1305", 256),
        S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => ("ECDHE-RSA-AES128-GCM-SHA256", 128),
        S::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => ("ECDHE-RSA-AES256-GCM-SHA384", 256),
        S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => ("ECDHE-RSA-CHACHA20-POLY1305", 256),
        _ => return None,
    })
}

/// What the negotiated session looks like, once the handshake is complete.
fn negotiated_of(conn: &rustls::Connection) -> Option<Negotiated> {
    let protocol = match conn.protocol_version()? {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        _ => return None,
    };
    let (cipher, key_bits) = match conn.negotiated_cipher_suite().map(|s| s.suite()).and_then(cipher_names) {
        Some((name, bits)) => (Some(name), Some(bits)),
        None => (None, None),
    };
    Some(Negotiated {
        protocol,
        cipher,
        key_bits,
        resumed: conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
        curve: conn.negotiated_key_exchange_group().and_then(|g| crate::params::curve_name(g.name())),
        faults: Faults::default(),
    })
}

/// What the handshake established; read by the public getters.
#[derive(Default)]
pub(crate) struct HandshakeInfo {
    pub sni: Option<String>,
    pub alpn: Option<Vec<u8>>,
    pub peer_cert: Option<CertificateDer<'static>>,
    /// The certificate chain the server sent, DER, leaf first; only when kept (`keep::Keep::certs`).
    pub chain: Option<Vec<u8>>,
    /// What the client sent; only when kept.
    pub client_chain: Option<ClientChain>,
    /// The ClientHello, as received; only on a server connection, and only when kept.
    pub hello: Option<Vec<u8>>,
    pub negotiated: Option<Negotiated>,
    /// A server's own certificate.
    pub presented: Option<Presented>,
    /// The keys of the session, if the operator wants them kept.
    pub keys: Option<Box<SessionKeys>>,
}

/// So much is encrypted into one buffer and handed over to be sent. (The records take a little more.)
const POSTED: usize = 16 * 1024;

pub(crate) struct Engine {
    tcp: TcpStream,
    conn: RefCell<rustls::Connection>,
    /// Ciphertext read from TCP and not yet consumed by rustls. Taken out of the cell
    /// while a TCP receive is in flight.
    inbuf: RefCell<Option<Buf>>,
    tx: TxLock,
    recv_busy: Cell<bool>,
    /// How much the next receive is expected to bring, by what the last one brought.
    expected: Cell<usize>,
    info: OnceCell<HandshakeInfo>,
    presented: Cell<Option<Presented>>,
    /// What was found out about the certificate that the peer has shown, now or in the session that is resumed.
    shown: Cell<Option<Shown>>,
    /// Set before the handshake by whoever made the connection (see `with_hello`, `sending_sni`).
    hello: RefCell<Option<Vec<u8>>>,
    sent_sni: RefCell<Option<String>>,
    /// What comes up of the keys before the handshake is over.
    keys: RefCell<Option<Box<SessionKeys>>>,
    /// Only of a connection whose client has sent early data (see `early`).
    pending: OnceCell<Box<Pending>>,
}

/// Result of trying to read plaintext without touching the socket.
enum Plain {
    Data(usize),
    Eof,
    Pending,
}

/// Clears the single-reader flag on drop, also on cancellation.
struct ReadGuard<'a>(&'a Cell<bool>);

impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// The socket as rustls writes to it: what it does not take at once "would block".
struct Now<'a> {
    tcp: &'a TcpStream,
    /// Its task has waited until it is its turn.
    waited: bool,
}

impl Write for Now<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_vectored(&[IoSlice::new(data)])
    }

    fn write_vectored(&mut self, records: &[IoSlice<'_>]) -> io::Result<usize> {
        let sent = if self.waited { self.tcp.send_ready(records) } else { self.tcp.send_now(records) };
        sent.unwrap_or_else(|| Err(io::ErrorKind::WouldBlock.into()))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn io_err(e: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl Engine {
    /// Wraps a connected socket and a fresh rustls connection. Call from inside `block_on`.
    pub(crate) fn new(tcp: TcpStream, conn: rustls::Connection) -> Engine {
        Engine {
            tcp,
            conn: RefCell::new(conn),
            inbuf: RefCell::new(None),
            tx: TxLock::default(),
            recv_busy: Cell::new(false),
            expected: Cell::new(0),
            info: OnceCell::new(),
            presented: Cell::new(None),
            shown: Cell::new(None),
            hello: RefCell::new(None),
            sent_sni: RefCell::new(None),
            keys: RefCell::new(None),
            pending: OnceCell::new(),
        }
    }

    /// The certificate was chosen before `conn` came here.
    pub(crate) fn presenting(self, cert: Option<Presented>) -> Engine {
        self.presented.set(cert);
        self
    }

    /// What is known of the certificate of a session that is being resumed, if `conn` was made with one.
    pub(crate) fn with_shown(self, shown: Option<Shown>) -> Engine {
        self.shown.set(shown);
        self
    }

    pub(crate) fn with_keys(self, keys: Option<Box<SessionKeys>>) -> Engine {
        self.keys.replace(keys);
        self
    }

    pub(crate) fn with_hello(self, hello: Option<Vec<u8>>) -> Engine {
        *self.hello.borrow_mut() = hello;
        self
    }

    pub(crate) fn sending_sni(self, name: Option<String>) -> Engine {
        *self.sent_sni.borrow_mut() = name;
        self
    }

    /// Whether a client has resumed a session with a certificate that a full handshake would not take any more.
    fn has_resumed_expired(&self) -> bool {
        let conn = self.conn.borrow();
        let shown = self.shown.get().unwrap_or(Shown::NOTHING);
        // (One that was let pass with an error may have expired long ago.)
        let is_over = |chain| !shown.is_current_now() || (shown.faults.is_none() && !crate::tickets::chain_valid_now(chain));
        matches!(&*conn, rustls::Connection::Server(_))
            && negotiated_of(&conn).is_some_and(|n| n.resumed)
            && conn.peer_certificates().is_some_and(|chain| !chain.is_empty() && is_over(chain))
    }

    /// Runs the handshake to completion, or until there is early data. Sends our flights as they are produced.
    pub(crate) async fn handshake(&self) -> io::Result<()> {
        loop {
            // Client: the ClientHello is produced before any read. Server: the flight after
            // ClientHello. Both are flushed before we wait for more input.
            self.flush().await?;
            if !self.conn.borrow().is_handshaking() {
                break;
            }
            if self.takes_early_data() {
                let _ = self.pending.set(Box::default());
                // (It may have come together with the first message, and rustls has it and has not looked at it.)
                self.process()?;
                break;
            }
            self.read_more().await?;
        }
        // A session is not resumed when the certificate of the client has expired; it may have done so
        // during the handshake, too.
        if self.has_resumed_expired() {
            let _ = self.shutdown_write().await;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "resumed client certificate has expired"));
        }
        let conn = self.conn.borrow();
        let faults = self.shown.get().map(|shown| shown.faults).unwrap_or_default();
        let negotiated = negotiated_of(&conn).map(|n| Negotiated { faults, ..n });
        let peers = conn.peer_certificates();
        let sni = match &*conn {
            rustls::Connection::Server(s) => s.server_name().map(str::to_owned),
            rustls::Connection::Client(_) => self.sent_sni.borrow_mut().take(),
        };
        let kept = peers.filter(|_| crate::keep::kept().certs);
        let presented = self.presented.take();
        // Only a listener has these. Nobody has verified a certificate that was let pass with an error, so there is no way
        // to tell of either, not even when the reason is gone by the time that its session is resumed.
        let checks = presented.as_ref().and_then(Presented::checks).filter(|_| faults.is_none());
        let info = HandshakeInfo {
            sni,
            alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
            peer_cert: peers.and_then(|c| c.first()).map(|c| c.clone().into_owned()),
            chain: kept.filter(|_| matches!(&*conn, rustls::Connection::Client(_))).map(joined),
            client_chain: kept.zip(checks).map(|(sent, checks)| ClientChain::new(sent, checks.clone(), UnixTime::now())),
            hello: self.hello.borrow_mut().take(),
            negotiated,
            presented,
            keys: self.keys.take(),
        };
        drop(conn);
        // Set once; a second handshake on the same engine does not happen.
        let _ = self.info.set(info);
        Ok(())
    }

    /// Whether the client has resumed a session that lets it send early data, and does.
    fn takes_early_data(&self) -> bool {
        match &mut *self.conn.borrow_mut() {
            rustls::Connection::Server(server) => server.early_data().is_some(),
            rustls::Connection::Client(_) => false,
        }
    }

    /// Whether the server has taken what was sent with the first message.
    pub(crate) fn took_early_data(&self) -> bool {
        matches!(&*self.conn.borrow(), rustls::Connection::Client(client) if client.is_early_data_accepted())
    }

    pub(crate) fn pending(&self) -> Option<&Pending> {
        self.pending.get().map(|pending| &**pending)
    }

    /// Goes on with a handshake whose client has sent early data, to its end. What comes after it stays here.
    pub(crate) async fn finish_handshake(&self) -> io::Result<()> {
        let Some(pending) = self.pending() else { return Ok(()) };
        while !pending.is_over() {
            if self.recv_busy.replace(true) {
                pending.over().await;
                return Ok(());
            }
            let _guard = ReadGuard(&self.recv_busy);
            self.read_more().await?;
        }
        Ok(())
    }

    pub(crate) fn info(&self) -> &HandshakeInfo {
        self.info.get().expect("handshake completed")
    }

    /// Receives plaintext into `buf`'s spare space, with `TcpStream::recv` semantics.
    pub(crate) async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        if self.recv_busy.replace(true) {
            let e = io::Error::new(
                io::ErrorKind::InvalidInput,
                "concurrent recv on a TLS stream",
            );
            return (Err(e), buf);
        }
        let _guard = ReadGuard(&self.recv_busy);
        if buf.spare_mut().is_empty() {
            let e = io::Error::new(io::ErrorKind::InvalidInput, "recv into a full buffer");
            return (Err(e), buf);
        }
        loop {
            match self.plain_read(buf.spare_mut()) {
                Ok(Plain::Data(n)) => {
                    buf.commit(n);
                    return (Ok(n), buf);
                }
                Ok(Plain::Eof) => return (Ok(0), buf),
                Ok(Plain::Pending) => {}
                Err(e) => return (Err(e), buf),
            }
            if let Err(e) = self.read_more().await {
                return (Err(e), buf);
            }
        }
    }

    /// See `AsyncStream::recv_first`. (To break off a receive loses nothing: what has come is kept here,
    /// not in it.)
    pub(crate) async fn recv_first(&self, buf: fn() -> Buf) -> (io::Result<usize>, Buf) {
        let mut b = buf();
        match self.plain_read(b.spare_mut()) {
            Ok(Plain::Data(n)) => {
                b.commit(n);
                return (Ok(n), b);
            }
            Ok(Plain::Pending) if self.residue_len() == 0 => {}
            // The other cases come out again.
            _ => return self.recv(b).await,
        }
        drop(b);
        self.tcp.readable().await;
        self.recv(buf()).await
    }

    /// Encrypts all of `buf`, sending as it goes. `buf` comes back advanced past what was sent.
    pub(crate) async fn send_all(&self, mut buf: Buf) -> (io::Result<()>, Buf) {
        let _guard = self.tx.lock().await;
        while !buf.is_empty() {
            // As many records as rustls keeps for us: four full ones.
            let taken = self.conn.borrow_mut().writer().write(buf.as_slice());
            let n = match taken {
                Ok(0) => return (Err(io::ErrorKind::WriteZero.into()), buf),
                Ok(n) => n,
                Err(e) => return (Err(e), buf),
            };
            if let Err(e) = self.send_pending().await {
                return (Err(e), buf);
            }
            buf.advance(n);
        }
        (Ok(()), buf)
    }

    /// Whether [`post`](Self::post) takes `n` bytes now.
    pub(crate) fn may_post(&self, n: usize) -> bool {
        n <= POSTED && !self.tx.is_held() && !self.conn.borrow().wants_write() && self.tcp.may_post()
    }

    /// Encrypts all of `buf` and hands it over to be sent: see `AsyncStream::post`.
    pub(crate) fn post(&self, buf: Buf) -> Result<(), Buf> {
        if !self.may_post(buf.len()) {
            return Err(buf);
        }
        let mut conn = self.conn.borrow_mut();
        // (It is less than rustls keeps for us, so that it takes all or, broken, nothing.)
        if !matches!(conn.writer().write(buf.as_slice()), Ok(n) if n == buf.len()) {
            return Err(buf);
        }
        let mut records = rt::buf_pool().get();
        while conn.wants_write() {
            let mut room = records.spare_mut();
            match conn.write_tls(&mut room) {
                Ok(n) if n > 0 => records.commit(n),
                _ => break,
            }
        }
        if self.tcp.post(records).is_err() {
            debug_assert!(false, "`may_post` has said that it can be");
        }
        Ok(())
    }

    /// Sends close_notify, then half-closes TCP. The peer's `recv` then returns `Ok(0)`.
    pub(crate) async fn shutdown_write(&self) -> io::Result<()> {
        let _guard = self.tx.lock().await;
        self.conn.borrow_mut().send_close_notify();
        self.send_pending().await?;
        self.tcp.shutdown_write()
    }

    pub(crate) fn tcp(&self) -> &TcpStream {
        &self.tcp
    }

    // ----- synchronous steps: no awaits ----------------------------------------------------

    /// Sends the queue as far as the socket takes it now. False: something is left.
    fn send_at_once(&self, waited: bool) -> io::Result<bool> {
        let mut conn = self.conn.borrow_mut();
        while conn.wants_write() {
            match conn.write_tls(&mut Now { tcp: &self.tcp, waited }) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    /// Early data that is here already.
    fn early_read(&self, pending: &Pending, spare: &mut [u8]) -> io::Result<Plain> {
        let mut conn = self.conn.borrow_mut();
        if let rustls::Connection::Server(server) = &mut *conn
            && let Some(mut early) = server.early_data()
        {
            let n = early.read(spare)?;
            if n > 0 {
                return Ok(Plain::Data(n));
            }
        }
        pending.is_read.set(pending.is_over());
        Ok(Plain::Pending)
    }

    /// Reads plaintext without touching the socket.
    fn plain_read(&self, spare: &mut [u8]) -> io::Result<Plain> {
        if let Some(pending) = self.pending().filter(|pending| !pending.is_read.get()) {
            match self.early_read(pending, spare)? {
                Plain::Pending if pending.is_read.get() => {}
                read => return Ok(read),
            }
        }
        match self.conn.borrow_mut().reader().read(spare) {
            Ok(0) => Ok(Plain::Eof),
            Ok(n) => Ok(Plain::Data(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Plain::Pending),
            Err(e) => Err(e),
        }
    }

    /// Whether the peer has sent something that nobody has read, as far as it is here already.
    pub(crate) fn holds_unread(&self) -> bool {
        let is_empty = matches!(self.conn.borrow_mut().reader().fill_buf(), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        !is_empty || self.residue_len() > 0
    }

    fn residue_len(&self) -> usize {
        self.inbuf.borrow().as_ref().map_or(0, Buf::len)
    }

    /// Feeds buffered ciphertext to rustls. Returns how many bytes rustls consumed.
    fn feed(&self) -> io::Result<usize> {
        let consumed = {
            let mut inbuf = self.inbuf.borrow_mut();
            let Some(buf) = inbuf.as_mut() else {
                return Ok(0);
            };
            if buf.is_empty() {
                return Ok(0);
            }
            let mut data = buf.as_slice();
            let n = self.conn.borrow_mut().read_tls(&mut data)?;
            buf.advance(n);
            if buf.is_empty() {
                *inbuf = None; // back to its pool: the connection may rest now
            }
            n
        };
        self.process()?;
        Ok(consumed)
    }

    /// Lets rustls process what it has; its replies (an alert on failure) join the queue.
    fn process(&self) -> io::Result<()> {
        let r = if self.info.get().is_some() {
            crate::tickets::with_shown(&self.shown, || self.conn.borrow_mut().process_new_packets())
        } else {
            let (r, cert) = crate::tickets::with_shown(&self.shown, || {
                Presented::by(|| crate::keylog::catching(&self.keys, || self.conn.borrow_mut().process_new_packets()))
            });
            if cert.is_some() {
                self.presented.set(cert);
            }
            r
        };
        if let Some(pending) = self.pending()
            && !self.conn.borrow().is_handshaking()
        {
            pending.end();
        }
        r.map(|_| ()).map_err(io_err)
    }

    // ----- asynchronous steps ----------------------------------------------------------------

    /// Makes progress on the read side: feeds buffered ciphertext if any, otherwise issues one
    /// TCP receive. Afterwards any reply rustls produced is sent if the write lock is free.
    async fn read_more(&self) -> io::Result<()> {
        if self.residue_len() > 0 {
            let fed = match self.feed() {
                Ok(n) => n,
                Err(e) => {
                    // Best effort: send rustls's alert to the peer, then report.
                    let _ = self.kick().await;
                    return Err(e);
                }
            };
            if fed == 0 {
                return Err(io::Error::other(
                    "rustls did not consume buffered ciphertext",
                ));
            }
            return self.kick().await;
        }
        let (r, mut buf) = self.tcp.recv(room_for(self.expected.get())).await;
        let n = r?;
        // A full buffer: there was more.
        self.expected.set(n + usize::from(buf.spare_mut().is_empty()));
        *self.inbuf.borrow_mut() = Some(buf);
        if n == 0 {
            // TCP FIN without close_notify. A clean close would have been seen as Ok(0) by `recv`
            // before we got here, because we only read the socket when no plaintext is pending.
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed the TCP connection without close_notify",
            ));
        }
        Ok(())
    }

    /// Sends the whole queue, waiting for the write lock if another writer holds it.
    async fn flush(&self) -> io::Result<()> {
        let _guard = self.tx.lock().await;
        self.send_pending().await
    }

    /// Sends the queue if the write lock is free; otherwise the holder will send it.
    async fn kick(&self) -> io::Result<()> {
        match self.tx.try_lock() {
            Some(_guard) => self.send_pending().await,
            None => Ok(()),
        }
    }

    /// Sends the queue front to back until it is empty. Caller holds the write lock.
    async fn send_pending(&self) -> io::Result<()> {
        let mut waited = false;
        while !self.send_at_once(waited)? {
            // Nothing is borrowed meanwhile: others can add to the queue.
            self.tcp.writable().await;
            waited = true;
        }
        Ok(())
    }
}

/// The certificates one after the other. What is no element of DER (the verifier passes over it) is left out: nobody
/// could tell where the next one begins.
pub(crate) fn joined(chain: &[CertificateDer<'_>]) -> Vec<u8> {
    let is_whole = |der: &&CertificateDer<'_>| crate::ocsp_der::whole(der, crate::ocsp_der::SEQUENCE).is_some();
    chain.iter().filter(is_whole).flat_map(|der| der.iter().copied()).collect()
}

/// A buffer for a receive that is expected to bring `n` bytes. A connection that rests waits with
/// a small one, one that brings much gets room for several full records.
fn room_for(n: usize) -> Buf {
    let (small, usual) = (rt::small_buf_pool(), rt::buf_pool());
    if n <= small.buf_size() {
        return small.get();
    }
    if n <= usual.buf_size() { usual.get() } else { rt::large_buf().unwrap_or_else(|| usual.get()) }
}

/// Converts the runtime's timeout error for handshakes.
pub(crate) async fn with_handshake_timeout<T>(
    limit: Duration,
    fut: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match rt::timeout(limit, fut).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TLS handshake timed out",
        )),
    }
}
