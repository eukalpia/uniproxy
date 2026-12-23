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
//! 3. **Ciphertext leaves through one ordered queue.** rustls numbers records in the order
//!    `writer().write()` and `write_tls()` produce them. Producers append to `staged`
//!    synchronously; only the holder of [`TxLock`] moves `staged` to the socket, front to back.
//!    `send_all` waits for the lock. `recv` never waits for it: if the lock is busy it leaves the
//!    bytes in `staged`, and the holder (which loops until `staged` is empty) sends them.
//!
//! Only one `recv` may be in flight at a time (two readers would split the ciphertext stream);
//! a second concurrent `recv` fails with `InvalidInput`. `send_all` may be called concurrently.
//!
//! Dropping a `recv` or `send_all` future mid-operation abandons the connection: the ciphertext
//! read or written so far is gone and the stream cannot be resumed. Drop the stream instead.

use std::cell::{Cell, OnceCell, RefCell};
use std::io::{self, Read, Write};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use uniproxy_buf::{Buf, BufPool};
use uniproxy_rt::{self as rt, TcpStream};

use crate::lock::TxLock;
use crate::presented::Presented;

/// Largest plaintext handed to rustls per `write` call: one TLS record.
pub(crate) const WRITE_CHUNK: usize = 16 * 1024;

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
    })
}

/// What the handshake established; read by the public getters.
#[derive(Default)]
pub(crate) struct HandshakeInfo {
    pub sni: Option<String>,
    pub alpn: Option<Vec<u8>>,
    pub peer_cert: Option<CertificateDer<'static>>,
    pub negotiated: Option<Negotiated>,
    /// A server's own certificate.
    pub presented: Option<Presented>,
}

pub(crate) struct Engine {
    tcp: TcpStream,
    conn: RefCell<rustls::Connection>,
    /// Ciphertext read from TCP and not yet consumed by rustls. Taken out of the cell
    /// while a TCP receive is in flight.
    inbuf: RefCell<Option<Buf>>,
    /// Ciphertext produced by rustls and not yet sent to the socket.
    staged: RefCell<Vec<u8>>,
    tx: TxLock,
    recv_busy: Cell<bool>,
    pool: BufPool,
    info: OnceCell<HandshakeInfo>,
    presented: Cell<Option<Presented>>,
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
            staged: RefCell::new(Vec::new()),
            tx: TxLock::default(),
            recv_busy: Cell::new(false),
            pool: rt::buf_pool(),
            info: OnceCell::new(),
            presented: Cell::new(None),
        }
    }

    /// The certificate was chosen before `conn` came here.
    pub(crate) fn presenting(self, cert: Option<Presented>) -> Engine {
        self.presented.set(cert);
        self
    }

    /// Runs the handshake to completion. Sends our flights as they are produced.
    pub(crate) async fn handshake(&self) -> io::Result<()> {
        loop {
            // Client: the ClientHello is produced before any read. Server: the flight after
            // ClientHello. Both are flushed before we wait for more input.
            self.drain_tls()?;
            self.flush().await?;
            if !self.conn.borrow().is_handshaking() {
                break;
            }
            self.read_more().await?;
        }
        let conn = self.conn.borrow();
        let sni = match &*conn {
            rustls::Connection::Server(s) => s.server_name().map(str::to_owned),
            rustls::Connection::Client(_) => None,
        };
        let info = HandshakeInfo {
            sni,
            alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
            peer_cert: conn
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.clone().into_owned()),
            negotiated: negotiated_of(&conn),
            presented: self.presented.take(),
        };
        drop(conn);
        // Set once; a second handshake on the same engine does not happen.
        let _ = self.info.set(info);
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

    /// Encrypts all of `buf`, sending as it goes. `buf` comes back advanced past what was sent.
    pub(crate) async fn send_all(&self, mut buf: Buf) -> (io::Result<()>, Buf) {
        while !buf.is_empty() {
            let take = buf.len().min(WRITE_CHUNK);
            let n = match self.encrypt(&buf.as_slice()[..take]) {
                Ok(0) => return (Err(io::ErrorKind::WriteZero.into()), buf),
                Ok(n) => n,
                Err(e) => return (Err(e), buf),
            };
            if let Err(e) = self.flush().await {
                return (Err(e), buf);
            }
            buf.advance(n);
        }
        (Ok(()), buf)
    }

    /// Sends close_notify, then half-closes TCP. The peer's `recv` then returns `Ok(0)`.
    pub(crate) async fn shutdown_write(&self) -> io::Result<()> {
        self.conn.borrow_mut().send_close_notify();
        self.drain_tls()?;
        self.flush().await?;
        self.tcp.shutdown_write()
    }

    pub(crate) fn tcp(&self) -> &TcpStream {
        &self.tcp
    }

    // ----- synchronous steps: no awaits, no socket I/O -------------------------------------

    /// Encrypts `data` into `staged`. Returns how many plaintext bytes rustls accepted.
    fn encrypt(&self, data: &[u8]) -> io::Result<usize> {
        let n = self.conn.borrow_mut().writer().write(data)?;
        self.drain_tls()?;
        Ok(n)
    }

    /// Moves all ciphertext rustls has ready into `staged`.
    fn drain_tls(&self) -> io::Result<()> {
        let mut conn = self.conn.borrow_mut();
        let mut staged = self.staged.borrow_mut();
        while conn.wants_write() {
            if conn.write_tls(&mut *staged)? == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Reads plaintext without touching the socket.
    fn plain_read(&self, spare: &mut [u8]) -> io::Result<Plain> {
        match self.conn.borrow_mut().reader().read(spare) {
            Ok(0) => Ok(Plain::Eof),
            Ok(n) => Ok(Plain::Data(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Plain::Pending),
            Err(e) => Err(e),
        }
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
            n
        };
        self.process()?;
        Ok(consumed)
    }

    /// Lets rustls process what it has, and stages any reply (or alert on failure).
    fn process(&self) -> io::Result<()> {
        let r = if self.info.get().is_some() {
            self.conn.borrow_mut().process_new_packets()
        } else {
            let (r, cert) = Presented::by(|| self.conn.borrow_mut().process_new_packets());
            if cert.is_some() {
                self.presented.set(cert);
            }
            r
        };
        self.drain_tls()?;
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
                    // Best effort: send the alert rustls staged for the peer, then report.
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
        let mut buf = self
            .inbuf
            .borrow_mut()
            .take()
            .unwrap_or_else(|| self.pool.get());
        buf.clear();
        let (r, buf) = self.tcp.recv(buf).await;
        let n = r?;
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

    /// Sends everything staged, waiting for the write lock if another writer holds it.
    async fn flush(&self) -> io::Result<()> {
        let _guard = self.tx.lock().await;
        self.send_staged().await
    }

    /// Sends everything staged if the write lock is free; otherwise the holder will send it.
    async fn kick(&self) -> io::Result<()> {
        match self.tx.try_lock() {
            Some(_guard) => self.send_staged().await,
            None => Ok(()),
        }
    }

    /// Sends `staged` front to back until empty. Caller holds the write lock.
    async fn send_staged(&self) -> io::Result<()> {
        loop {
            let mut buf = self.pool.get();
            {
                // Copy the front chunk out and remove it before awaiting, so producers can
                // keep appending behind it without any borrow across the await.
                let mut staged = self.staged.borrow_mut();
                if staged.is_empty() {
                    return Ok(());
                }
                let n = staged.len().min(buf.capacity());
                buf.spare_mut()[..n].copy_from_slice(&staged[..n]);
                buf.commit(n);
                staged.drain(..n);
            }
            let (r, _) = self.tcp.send_all(buf).await;
            r?;
        }
    }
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
