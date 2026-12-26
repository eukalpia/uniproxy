//! Connections to backend servers: plain TCP, or TLS on top of it (HAProxy `server ... ssl`).

use std::cell::{Cell, RefCell};
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_config::model::{Address, BackendTls, Sni};
use uniproxy_rt::{self as rt, AsyncStream, Pipe, TcpStream};
use uniproxy_tls::{ClientConfig, ServerName, TlsClientStream};

use crate::announce::Announce;
use crate::cut::{self, Cuttable, Fate, Why};
use crate::lb::{Room, Server};
use crate::way::{Way, way_for};

/// TLS settings of one server: the client config (trust roots, ALPN) and the name to send
/// as SNI and to verify the certificate against.
#[derive(Clone)]
pub struct ServerTls {
    pub config: Arc<ClientConfig>,
    /// The number of `config`, which no other one gets. (Its address in memory may be used again.)
    pub number: u64,
    /// For a server that is offered HTTP/2: the same without it, with its number.
    pub http1: Option<(Arc<ClientConfig>, u64)>,
    pub name: ServerName<'static>,
    /// What a new connection says with its first message, if the server allows that: see [`connect_saying`].
    pub says: Option<Arc<[u8]>>,
}

impl ServerTls {
    /// For a connection that will speak HTTP/1.1.
    pub fn without_http2(&self) -> ServerTls {
        let (config, number) = self.http1.clone().unwrap_or_else(|| (self.config.clone(), self.number));
        ServerTls { config, number, http1: None, name: self.name.clone(), says: None }
    }

    /// Whether something may go with the first message (`backend_tls.early_data`).
    pub fn takes_early_data(&self) -> bool {
        self.config.enable_early_data
    }
}

impl std::fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ServerTls({:?})", self.name)
    }
}

/// A connection to a server.
pub struct Upstream {
    /// The address it was made to. The server's own may have changed since.
    pub addr: Addr,
    /// The PROXY header sent first on it, if the server takes one.
    pub announced: Option<Announce>,
    /// Requests it has carried that ended cleanly (see [`Upstream::count_ended_request`]).
    requests: Cell<u32>,
    serves: Cell<Serves>,
    link: Rc<Link>,
}

/// Whose requests a connection to a server may carry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Serves {
    Everybody,
    /// The client connection with this number ([`Session::id`](crate::sessions::Session::id)).
    Client(u64),
    Nobody,
}

/// The part of a connection that the list of [`cut`] knows, too.
struct Link {
    transport: Transport,
    /// The numbers of the servers whose requests it carries. More than one if several routes
    /// share it: they name the same address.
    servers: RefCell<Vec<u64>>,
    fate: Fate,
    /// It carries no request, and waits for the next.
    rests: Cell<bool>,
    /// Its place among the connections of a server that has a strict limit for them.
    room: RefCell<Option<Room>>,
}

enum Transport {
    Plain(TcpStream),
    Tls(Box<TlsClientStream>),
}

impl Link {
    fn tcp(&self) -> &TcpStream {
        match &self.transport {
            Transport::Plain(s) => s,
            Transport::Tls(s) => s.tcp(),
        }
    }

    /// What reading has given. An end that we have made ourselves is not the end of what the
    /// server had to say.
    fn read(&self, got: io::Result<usize>) -> io::Result<usize> {
        match got {
            Ok(n) if n > 0 => Ok(n),
            _ if self.fate.why().is_some() => Err(io::Error::new(io::ErrorKind::ConnectionReset, "the sessions of the server were ended")),
            got => got,
        }
    }
}

impl Cuttable for Link {
    fn serves(&self, server: u64) -> bool {
        self.servers.borrow().contains(&server)
    }

    fn cut(&self, why: Why) {
        self.fate.seal(why);
        // It fails only if the connection is gone already.
        let _ = self.tcp().shutdown_both();
    }

    fn spare(&self) -> Option<bool> {
        let wanted = self.rests.get().then(|| self.room.borrow().as_ref().map(Room::is_wanted))??;
        if wanted {
            self.cut(Why::Spared);
            self.room.take();
        }
        Some(wanted)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        cut::forget(self);
    }
}

impl Upstream {
    fn new(addr: Addr, announced: Option<Announce>, transport: Transport) -> Upstream {
        let link = Rc::new(Link { transport, servers: RefCell::default(), fate: Fate::default(), rests: Cell::new(false), room: RefCell::default() });
        Upstream { addr, announced, requests: Cell::new(0), serves: Cell::new(Serves::Everybody), link }
    }

    /// The TCP socket underneath.
    pub fn tcp(&self) -> &TcpStream {
        self.link.tcp()
    }

    /// Whether nothing has come that belongs to no response: the next request would take it for its
    /// own. `surely`: also what has come this moment, which takes a system call.
    pub fn is_quiet(&self, surely: bool) -> bool {
        let tcp = self.tcp();
        !self.tls().is_some_and(TlsClientStream::holds_unread) && if surely { tcp.is_quiet() } else { tcp.seems_quiet() }
    }

    /// The TLS session; `None` in the clear.
    pub fn tls(&self) -> Option<&TlsClientStream> {
        match &self.link.transport {
            Transport::Plain(_) => None,
            Transport::Tls(s) => Some(s),
        }
    }

    /// Whether the server has got the first request already ([`connect_saying`]). Once.
    pub fn take_said(&self) -> bool {
        self.tls().is_some_and(TlsClientStream::take_said)
    }

    /// Whether it has been cut; to be asked now or when it is gone.
    pub fn fate(&self) -> &Fate {
        &self.link.fate
    }

    /// The server takes it for the user who has proved who he is on it (NTLM, Negotiate), and not for
    /// whoever sends a request. From now on it is for the client connection `client` alone. `None`: for
    /// nobody after this request, because more than one user may be behind that client connection.
    pub fn keep_for(&self, client: Option<u64>) {
        self.serves.set(client.map_or(Serves::Nobody, Serves::Client));
    }

    /// Whether it may carry a request of `client`.
    pub fn may_serve(&self, client: Option<u64>) -> bool {
        self.serves.get() == Serves::Everybody || self.is_own_of(client)
    }

    /// Whether it is [kept for](Self::keep_for) `client`.
    pub fn is_own_of(&self, client: Option<u64>) -> bool {
        client.is_some_and(|id| self.serves.get() == Serves::Client(id))
    }

    /// Whether anybody may use it again.
    pub fn is_of_use(&self) -> bool {
        self.serves.get() != Serves::Nobody
    }

    /// Counts one request that ended cleanly on it and returns how many have ended so far.
    pub fn count_ended_request(&self) -> u32 {
        let n = self.requests.get().saturating_add(1);
        self.requests.set(n);
        n
    }

    /// How many requests have ended cleanly on it.
    pub fn ended_requests(&self) -> u32 {
        self.requests.get()
    }

    /// It carries no request now, until it [serves](Self::serve) a server again. `false`: it has been cut
    /// at once, for another connection that the server has no place for otherwise.
    pub fn rest(&self) -> bool {
        self.link.rests.set(true);
        self.link.spare() != Some(true)
    }

    /// From now on it carries the requests of `server` and of no other.
    pub fn serve(&self, server: &Server) {
        self.link.rests.set(false);
        let mut servers = self.link.servers.borrow_mut();
        if *servers != [server.number()] {
            servers.clear();
            servers.push(server.number());
        }
    }

    /// It carries requests of `server` as well.
    pub fn serve_also(&self, server: &Server) {
        self.link.rests.set(false);
        let mut servers = self.link.servers.borrow_mut();
        if !servers.contains(&server.number()) {
            servers.push(server.number());
        }
    }
}

impl AsyncStream for Upstream {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        let (got, buf) = match &self.link.transport {
            Transport::Plain(s) => s.recv(buf).await,
            Transport::Tls(s) => s.recv(buf).await,
        };
        (self.link.read(got), buf)
    }
    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        match &self.link.transport {
            Transport::Plain(s) => s.send_all(buf).await,
            Transport::Tls(s) => s.send_all(buf).await,
        }
    }
    async fn shutdown_write(&self) -> io::Result<()> {
        match &self.link.transport {
            Transport::Plain(s) => AsyncStream::shutdown_write(s).await,
            Transport::Tls(s) => s.shutdown_write().await,
        }
    }
    fn post(&self, buf: Buf) -> Result<(), Buf> {
        match self.as_tcp() {
            Some(s) => s.post(buf),
            None => Err(buf),
        }
    }
    fn has_posted(&self) -> bool {
        self.as_tcp().is_some_and(TcpStream::has_posted)
    }
    fn as_tcp(&self) -> Option<&TcpStream> {
        match &self.link.transport {
            Transport::Plain(s) => Some(s),
            Transport::Tls(_) => None,
        }
    }
    fn is_cut(&self) -> bool {
        self.link.fate.why().is_some()
    }
    fn takes_pipes(&self) -> bool {
        self.as_tcp().is_some()
    }
    async fn fill(&self, pipe: &mut Pipe, most: usize) -> io::Result<usize> {
        match &self.link.transport {
            Transport::Plain(s) => self.link.read(s.fill(pipe, most).await),
            Transport::Tls(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
    async fn drain(&self, pipe: &mut Pipe) -> io::Result<usize> {
        match &self.link.transport {
            Transport::Plain(s) => s.drain(pipe).await,
            Transport::Tls(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

/// Connects to `server` within `limit`, TLS handshake included. For health checks and other
/// connections with no client: a server with `send-proxy` gets a LOCAL header.
pub async fn connect(server: &Server, limit: Duration) -> io::Result<Upstream> {
    connect_for(server, server.introduction().announce(None, None), limit).await
}

/// Like [`connect`], for the request of a client, which follows at once. The server is told what
/// `announced` says.
pub async fn connect_for(server: &Server, announced: Option<Announce>, limit: Duration) -> io::Result<Upstream> {
    connect_with(server, server.tls.as_ref(), announced, limit, true).await
}

/// Like [`connect_for`], for a request that only HTTP/1.1 can carry: TLS does not offer HTTP/2.
pub async fn connect_http1(server: &Server, announced: Option<Announce>, limit: Duration) -> io::Result<Upstream> {
    let tls = server.tls.as_ref().map(ServerTls::without_http2);
    connect_with(server, tls.as_ref(), announced, limit, true).await
}

/// Like [`connect_http1`], and the request goes with the first message of TLS if the server has given a session that allows
/// it; [`Upstream::take_said`] tells then that it is there. It must be one that may come twice.
pub async fn connect_saying(server: &Server, announced: Option<Announce>, limit: Duration, request: Vec<u8>) -> io::Result<Upstream> {
    let tls = server.tls.as_ref().map(|tls| ServerTls { says: Some(request.into()), ..tls.without_http2() });
    connect_with(server, tls.as_ref(), announced, limit, true).await
}

/// Like [`connect_for`], with these TLS settings instead of the server's. `begins`: this side has
/// something to say at once.
///
/// A name with several addresses is tried address by address, beginning with the one that
/// answered last: `localhost` is `::1` first on many systems, and the server listens on
/// `127.0.0.1` only. Each gets an equal share of the time that is left.
pub async fn connect_with(
    server: &Server,
    tls: Option<&ServerTls>,
    announced: Option<Announce>,
    limit: Duration,
    begins: bool,
) -> io::Result<Upstream> {
    if !server.is_placed() {
        server.lost();
        return Err(io::Error::new(io::ErrorKind::NotFound, "its name has no address"));
    }
    let (first, cuts) = (server.addr(), server.cuts());
    let addrs: Vec<Addr> = std::iter::once(first).chain(server.others(first)).collect();
    let begins = begins || tls.is_some() || announced.as_ref().is_some_and(|a| !a.header().is_empty());
    let way = way_for(server.way().map(|w| &**w), announced.as_ref(), begins)?;
    let by = Instant::now() + limit;
    let room = room(server, limit).await?;
    let up = connect_first(&addrs, tls, announced, by.saturating_duration_since(Instant::now()), &way).await?;
    up.link.room.replace(room);
    up.serve(server);
    cut::remember(&up.link);
    // On the list first, and then the look: an order that comes from now on finds it there.
    if server.cuts() != cuts {
        return Err(io::Error::new(io::ErrorKind::ConnectionReset, "its sessions were ended in the meantime"));
    }
    server.answered(up.addr);
    Ok(up)
}

/// The place of one more connection to a server that has a strict limit for them. While there is none, a
/// connection that rests is closed for it.
async fn room(server: &Server, limit: Duration) -> io::Result<Option<Room>> {
    let Some(rooms) = server.rooms() else { return Ok(None) };
    let number = server.number();
    let room = rt::timeout(limit, rooms.take(|| cut::spare(number))).await;
    room.map(Some).map_err(|_| io::Error::new(io::ErrorKind::QuotaExceeded, "all its connections are in use (strict_max_connections)"))
}

/// Connects to the first of `addrs` that answers: each in turn, with an equal share of `limit`
/// for the ones that are left. `announced` is the PROXY header sent first, if any.
pub async fn connect_first(
    addrs: &[Addr],
    tls: Option<&ServerTls>,
    announced: Option<Announce>,
    limit: Duration,
    way: &Way,
) -> io::Result<Upstream> {
    let by = Instant::now() + limit;
    let mut left = addrs.len().max(1) as u32;
    let several = addrs.len() > 1;
    let mut failed: Option<io::Error> = None;
    for &addr in addrs {
        let share = by.saturating_duration_since(Instant::now()) / left;
        left -= 1;
        let attempt = connect_to(addr, tls, announced.as_ref(), way);
        match rt::timeout(share, attempt).await.unwrap_or_else(|_| Err(late(share))) {
            Ok(transport) => return Ok(Upstream::new(addr, announced, transport)),
            Err(e) if several => {
                failed = Some(match failed {
                    None => io::Error::new(e.kind(), format!("{addr}: {e}")),
                    Some(f) => {
                        // What is known of the server matters more than what is missing here.
                        let kind = if rt::failed_here(&e) { f.kind() } else { e.kind() };
                        io::Error::new(kind, format!("{f}; {addr}: {e}"))
                    }
                });
            }
            Err(e) => failed = Some(e),
        }
    }
    Err(failed.unwrap_or_else(|| late(limit)))
}

fn late(limit: Duration) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("no answer within {limit:.1?}"))
}

/// One address: the connection, the PROXY header if any, then TLS. The header is the first thing on the
/// wire, before the handshake.
async fn connect_to(addr: Addr, tls: Option<&ServerTls>, announced: Option<&Announce>, way: &Way) -> io::Result<Transport> {
    let tcp = way.open(addr).await?;
    if let Some(header) = announced.map(Announce::header).filter(|h| !h.is_empty()) {
        tcp.send_all(Buf::from_vec(header.to_vec())).await.0?;
    }
    match tls {
        None => Ok(Transport::Plain(tcp)),
        Some(t) => {
            let name = announced.and_then(Announce::name).unwrap_or(&t.name).clone();
            let s = TlsClientStream::connect_saying(tcp, name, t.config.clone(), t.says.as_deref().unwrap_or_default()).await?;
            Ok(Transport::Tls(Box::new(s)))
        }
    }
}

/// The settings of a client's TLS, and the protocols that it offers.
type MadeOf = (BackendTls, Vec<Vec<u8>>);

/// Builds [`ServerTls`] for configured backends, sharing one client config per distinct
/// `backend_tls` (and `http2`). Files named there are read here, so a reload reads them again.
pub struct TlsBuilder {
    base_dir: Option<std::path::PathBuf>,
    confined: bool,
    /// By what they were made of: the settings, and the protocols that are offered.
    configs: std::collections::HashMap<MadeOf, (Arc<ClientConfig>, u64)>,
}

impl TlsBuilder {
    /// `base_dir`: relative paths in `backend_tls` are resolved against it (the config file's directory).
    pub fn new(base_dir: Option<std::path::PathBuf>) -> TlsBuilder {
        TlsBuilder { base_dir, confined: false, configs: std::collections::HashMap::new() }
    }

    /// For runtime `add server`: reads only regular files within `base_dir` (no absolute paths,
    /// no `..`, no links leaving the directory), capped at 16 MiB, without echoing host paths.
    pub fn confined(base_dir: Option<std::path::PathBuf>) -> TlsBuilder {
        TlsBuilder { base_dir, confined: true, configs: std::collections::HashMap::new() }
    }

    /// Reads a file of `backend_tls`, resolving a relative path against the config directory.
    fn read(&self, p: &std::path::Path) -> Result<Vec<u8>, String> {
        if self.confined {
            return self.read_confined(p);
        }
        let full = match (&self.base_dir, p.is_relative()) {
            (Some(base), true) => base.join(p),
            _ => p.to_path_buf(),
        };
        uniproxy_io::file::read_whole(&full, 64 << 20).map_err(|e| format!("backend_tls {}: {e}", full.display()))
    }

    /// Confined read for runtime `add server`: rejects paths outside `base_dir` before opening,
    /// never blocks on FIFOs, and does not reveal the host directory in errors.
    fn read_confined(&self, p: &std::path::Path) -> Result<Vec<u8>, String> {
        use std::os::unix::ffi::OsStrExt;
        use std::path::Component;
        use uniproxy_io::file::{Dir, Disk, Links, Opened, is_refused_link};

        const MAX_RUNTIME_FILE: u64 = 16 << 20;
        if p.is_absolute() {
            return Err("backend_tls: runtime file path must stay within the configuration directory".into());
        }
        let mut rel = Vec::new();
        for comp in p.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(part) => {
                    let bytes = part.as_bytes();
                    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'/') {
                        return Err("backend_tls: invalid runtime file path".into());
                    }
                    if !rel.is_empty() {
                        rel.push(b'/');
                    }
                    rel.extend_from_slice(bytes);
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err("backend_tls: runtime file path must stay within the configuration directory".into());
                }
            }
        }
        if rel.is_empty() {
            return Err("backend_tls: empty runtime file path".into());
        }
        let Some(base) = &self.base_dir else {
            return Err("backend_tls: runtime TLS files require a configuration directory".into());
        };
        let dir = Dir::at(base, Disk::Wait)
            .map_err(|_| "backend_tls: configuration directory is not accessible".to_string())?;
        let opened = dir.open(&rel, Links::Inside, &|_| true, Disk::Wait).map_err(|e| {
            if is_refused_link(&e) {
                "backend_tls: runtime file path must stay within the configuration directory".to_string()
            } else if e.kind() == io::ErrorKind::NotFound {
                "backend_tls: runtime TLS file not found".to_string()
            } else {
                "backend_tls: runtime TLS file cannot be opened".to_string()
            }
        })?;
        let file = match opened {
            Opened::File(f) => f,
            Opened::Dir | Opened::Other => return Err("backend_tls: not a regular file".into()),
        };
        if file.facts().len > MAX_RUNTIME_FILE {
            return Err(format!("backend_tls: longer than {MAX_RUNTIME_FILE} bytes"));
        }
        let mut out = Vec::with_capacity(usize::try_from(file.facts().len).unwrap_or(0));
        let mut at = 0u64;
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = file
                .read_at(&mut chunk, at, Disk::Wait)
                .map_err(|_| "backend_tls: runtime TLS file read failed".to_string())?;
            if n == 0 {
                break;
            }
            at = at.saturating_add(n as u64);
            if at > MAX_RUNTIME_FILE {
                return Err(format!("backend_tls: longer than {MAX_RUNTIME_FILE} bytes"));
            }
            out.extend_from_slice(&chunk[..n]);
        }
        Ok(out)
    }

    /// TLS settings for backend `b`, or `None` for a plain one.
    pub fn server(&mut self, b: &uniproxy_config::model::Backend, opts: &BackendTls) -> Result<Option<ServerTls>, String> {
        if !b.tls {
            return Ok(None);
        }
        let opts = b.tls_as(opts);
        // As the rules for names go, no certificate can be for this one (RFC 6761).
        let nobody = || ServerName::try_from("no-name.invalid").expect("a valid name");
        let offers = |http2| if http2 { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { vec![b"http/1.1".to_vec()] };
        let (config, number) = self.config(opts, offers(b.http2))?;
        let http1 = if b.http2 { Some(self.config(opts, offers(false))?) } else { None };
        // SNI and the name checked against the certificate: explicit, else the host name of
        // the address, else the IP (certificates can carry IP SANs). A name that each request has of
        // its own comes with the request ([`Announce::name`]): this one is for the others.
        let name = match (&opts.sni, &b.addr) {
            (Some(Sni::Name(n)), _) => ServerName::try_from(n.clone()).map_err(|e| format!("backend_tls.sni {n}: {e}"))?,
            // The name comes with the request, and without one no certificate is good enough.
            (Some(Sni::Format(_)), Address::Unix(_)) => nobody(),
            (Some(Sni::Format(_)), _) if matches!(b.replicas, uniproxy_config::model::Replicas::Records(_)) => nobody(),
            (_, _) if matches!(b.replicas, uniproxy_config::model::Replicas::Records(_)) => {
                return Err(format!("the servers of an SRV name need backend_tls.sni: the name in their certificate ({:?})", b.addr));
            }
            (_, Address::Name { host, .. }) => {
                ServerName::try_from(host.clone()).map_err(|e| format!("backend {host}: {e}"))?
            }
            (_, Address::Ip(addr)) => ServerName::IpAddress(addr.ip().into()),
            _ => return Err("a server with TLS and no host name needs a name in backend_tls.sni".into()),
        };
        Ok(Some(ServerTls { config, number, http1, name, says: None }))
    }

    /// [`TlsBuilder::server`] with an offer of the protocols `alpn` and no others.
    pub fn offering(&mut self, b: &uniproxy_config::model::Backend, opts: &BackendTls, alpn: Vec<Vec<u8>>) -> Result<Option<ServerTls>, String> {
        let Some(tls) = self.server(b, opts)? else { return Ok(None) };
        let (config, number) = self.config(b.tls_as(opts), alpn)?;
        Ok(Some(ServerTls { config, number, http1: None, ..tls }))
    }

    /// The settings `opts` with an offer of the protocols `alpn`.
    fn config(&mut self, opts: &BackendTls, alpn: Vec<Vec<u8>>) -> Result<(Arc<ClientConfig>, u64), String> {
        use uniproxy_tls::RootsChoice;
        static MADE: AtomicU64 = AtomicU64::new(0);
        // The name is no part of it.
        let key = (BackendTls { sni: None, ..opts.clone() }, alpn.clone());
        if let Some(c) = self.configs.get(&key) {
            return Ok(c.clone());
        }
        let roots = match (opts.verify, &opts.ca) {
            (false, _) => RootsChoice::DangerousInsecureSkipVerifyForTestBackends,
            // `@system-ca`: the CA certificates of the system (see `uniproxy_tls::system_ca_pem`).
            (true, Some(path)) if path.as_os_str() == "@system-ca" => RootsChoice::CustomCaPem(uniproxy_tls::system_ca_pem()?),
            (true, Some(path)) => RootsChoice::CustomCaPem(self.read(path)?),
            (true, None) => RootsChoice::WebPki,
        };
        let identity = match (&opts.cert, &opts.key) {
            (Some(c), Some(k)) => Some((self.read(c)?, self.read(k)?)),
            _ => None,
        };
        let crl_pem = match &opts.crl {
            Some(p) => Some(self.read(p)?),
            None => None,
        };
        let verify_host = match &opts.verify_host {
            Some(n) => Some(ServerName::try_from(n.clone()).map_err(|e| format!("backend_tls.verify_host {n}: {e}"))?),
            None => None,
        };
        let params = uniproxy_tls::TlsParams {
            min: opts.min_version,
            max: opts.max_version,
            cipher_suites: opts.cipher_suites.clone(),
            curves: opts.curves.clone(),
            sigalgs: uniproxy_tls::sigalg_schemes(&opts.sigalgs).map_err(|e| format!("backend_tls.sigalgs: {e}"))?,
            client_sigalgs: uniproxy_tls::sigalg_schemes(&opts.client_sigalgs).map_err(|e| format!("backend_tls.client_sigalgs: {e}"))?,
            ..Default::default()
        };
        let c = uniproxy_tls::client_config_with(uniproxy_tls::ClientOptions {
            roots,
            alpn,
            params,
            identity,
            crl_pem,
            verify_host,
            session_reuse: opts.session_reuse,
            early_data: opts.early_data,
        })
        .map_err(|e| format!("backend_tls: {e}"))?;
        let numbered = (c, MADE.fetch_add(1, Relaxed));
        self.configs.insert(key, numbered.clone());
        Ok(numbered)
    }
}
