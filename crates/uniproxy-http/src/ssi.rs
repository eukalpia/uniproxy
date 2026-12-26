//! `ssi`: pages that include others of their site. [`uniproxy_ssi`] reads the pages, on their way through the
//! `Recoder` of the exchange; this says which answers are pages, what is known of the request, and gets what
//! is to be included.
//!
//! An include is a request of its own to the same site, from the same client and with its fields, so it goes
//! through the same rules and logins: a page can include nothing that its visitor could not open. Its text is
//! put in as it is: commands in it have been carried out on its own way, or are none.
//!
//! What has been put together is for one visitor. It is not stored in the cache; what it is made of may be,
//! and so may a page without commands.

use std::cell::Cell;
use std::future::Future;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use uniproxy_compress::{Algo, Opening};
use uniproxy_config::model::SsiUse;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::pipe::Patience;
use uniproxy_h1::{BodyKind, Header, Method, Request, Response, Status, Version, check_request_line, parse_response};
use uniproxy_route::Router;
use uniproxy_rt::{self as rt, Leaving, note};
use uniproxy_ssi::{Page, Pull, Variables};

use crate::access_log;
use crate::client_conn::ClientConn;
use crate::decide::{self, Broken, Memo, Plan, Waiting, host_without_port, unix_now};
use crate::exchange::{self, Body, Exchange, Gone, Head, Outlet};
use crate::fields::Room;
use crate::forward_auth::Nothing;
use crate::head::{method_bytes, split_target};
use crate::io::BodyError;
use crate::replace::{has_type, is_coded, is_one_of, retold};
use crate::reply::{Halt, Over, OwnReply};
use crate::server_conn::ServerConn;
use crate::service::{RouteRt, Worker};
use crate::timeline::Arrival;

/// Pages in pages in pages: deeper ones include nothing.
const DEEPEST: u8 = 5;

/// So many times as large as it came may a page become that a server has compressed unasked.
const RATIO: u32 = 100;

/// The `ssi` of a route.
pub(crate) struct Ssi {
    types: Vec<String>,
    silent: bool,
    max_includes: u32,
    max_size: usize,
    timeout: Duration,
    told: Arc<Told>,
    /// For a server that compresses though it was asked not to.
    pub(crate) opening: Opening,
}

/// Compiles what the routes, or else their sites, say into `routes`.
pub(crate) fn compile(router: &Router, routes: &mut [RouteRt]) {
    for (id, route) in router.route_ids().zip(routes) {
        let RouteRt::Proxy(route) = route else { continue };
        let site = router.site_config(router.site_of(id));
        let Some(SsiUse::On(ssi)) = router.route_config(id).ssi.as_ref().or(site.ssi.as_ref()) else { continue };
        route.ssi = Some(Arc::new(Ssi {
            types: ssi.types.clone(),
            silent: ssi.silent,
            max_includes: ssi.max_includes,
            max_size: ssi.max_size.0 as usize,
            timeout: ssi.timeout,
            told: Arc::default(),
            opening: Opening { algorithms: vec![Algo::Gzip, Algo::Deflate], always: false, ratio: Some(RATIO) },
        }));
    }
}

/// A page with a mistake has it whenever somebody opens it: the operator hears of it now and then.
#[derive(Default)]
struct Told {
    /// The last time, in seconds since 1970, and how many mistakes there were since.
    at: AtomicU64,
    since: AtomicU64,
}

impl Told {
    const EVERY: u64 = 10;

    fn tell(&self, what: impl FnOnce() -> String) {
        let (now, last) = (unix_now(), self.at.load(Relaxed));
        if now.abs_diff(last) < Told::EVERY || self.at.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
            self.since.fetch_add(1, Relaxed);
            return;
        }
        match self.since.swap(0, Relaxed) {
            0 => note!("ssi: {}", what()),
            more => note!("ssi: {} (and {more} more since the last line)", what()),
        }
    }
}

/// What the includes of one answer may still take: those of the pages in it as well.
pub(crate) struct Allowance {
    left: Cell<u32>,
    size: usize,
    time: Duration,
    told: Arc<Told>,
    /// Since the first of them.
    until: Cell<Option<Instant>>,
}

/// A request that is made for an include, and not by a client.
#[derive(Clone)]
pub(crate) struct Inner {
    depth: u8,
    allowance: Rc<Allowance>,
}

/// What is known of the request for a page.
pub(crate) struct Host {
    conn: Rc<ClientConn>,
    /// Path and query, and the fields, as they were received: an include is another request of the same
    /// client, and the rules run on it again.
    came: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// What the page is told: the same as its server.
    seen: Seen,
    of: Inner,
}

/// A request as the rules have left it.
struct Seen {
    method: Vec<u8>,
    /// Path and query.
    origin: Vec<u8>,
    host: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Fields that are about the request for the page alone: its body, its connection, and what the client has
/// of the page already.
fn stays_behind(name: &[u8]) -> bool {
    let begins = |with: &[u8]| name.get(..with.len()).is_some_and(|n| n.eq_ignore_ascii_case(with));
    const ALONE: [&[u8]; 5] = [b"accept-encoding", b"range", b"expect", b"upgrade", b"te"];
    begins(b"content-") || begins(b"if-") || uniproxy_h1::is_hop_by_hop(name) || ALONE.iter().any(|n| name.eq_ignore_ascii_case(n))
}

impl Ssi {
    /// `received`: the request as it came, with its path and query; `req`: as the rules have left it, for `host`;
    /// `inner`: it is for an include itself.
    pub(crate) fn host(&self, conn: &Rc<ClientConn>, (received, came): (&Request<'_, '_>, &[u8]), (req, host): (&Request<'_, '_>, &[u8]), inner: Option<&Inner>) -> Rc<Host> {
        let of = inner.cloned().unwrap_or_else(|| {
            let allowance = Allowance { left: Cell::new(self.max_includes), size: self.max_size, time: self.timeout, told: self.told.clone(), until: Cell::new(None) };
            Inner { depth: 0, allowance: Rc::new(allowance) }
        });
        let owned = |h: &Header<'_>| (h.name.to_vec(), h.value.to_vec());
        Rc::new(Host {
            conn: conn.clone(),
            came: came.to_vec(),
            headers: received.headers.iter().filter(|h| !stays_behind(h.name)).map(owned).collect(),
            seen: Seen {
                method: method_bytes(&req.method).to_vec(),
                origin: split_target(req.target).1.into_owned(),
                host: host.to_vec(),
                headers: req.headers.iter().map(owned).collect(),
            },
            of,
        })
    }

    /// Whether a file of this type is a page.
    pub(crate) fn reads(&self, content_type: &str) -> bool {
        has_type(&self.types, content_type.as_bytes())
    }

    /// Whether an answer with this head is a page.
    pub(crate) fn takes(&self, resp: &Response<'_, '_>) -> bool {
        resp.status >= 200 && !matches!(resp.status, 204 | 304) && is_one_of(&self.types, resp.headers)
    }

    /// What becomes of a page whose body follows as `body` says; `head`: that is to a HEAD. `None`: it is none.
    /// `Err`: it is a part of one, in which commands would show that begin or end somewhere else.
    pub(crate) fn compose(&self, resp: &Response<'_, '_>, body: BodyKind, head: bool, (w, host): (&Rc<Worker>, &Rc<Host>)) -> Result<Option<Composed>, u16> {
        let has_body = !matches!(body, BodyKind::None | BodyKind::Length(0));
        // (Several parts at once come in an envelope, and nobody has asked for that.)
        if resp.status == 206 && is_one_of(&["multipart/byteranges".to_owned()], resp.headers) {
            return Err(416);
        }
        if !self.takes(resp) || !(has_body || head) || is_coded(resp.headers) {
            return Ok(None);
        }
        if resp.status == 206 {
            return Err(416);
        }
        // Nobody can say whether it has changed: the includes are not asked.
        let headers = retold(resp.headers, has_body).into_iter().filter(|(name, _)| !name.eq_ignore_ascii_case(b"etag")).collect();
        let composer = has_body.then(|| {
            // (An address in the page begins where the visitor is, and not where a rule has taken the request.)
            let path = host.came.split(|b| *b == b'?').next().unwrap_or_default();
            Box::new(Composer { page: Page::new(&String::from_utf8_lossy(path), self.silent), host: host.clone(), w: w.clone() })
        });
        Ok(Some(Composed { headers, composer }))
    }
}

/// A page with another text.
pub(crate) struct Composed {
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// `None`: it has no body.
    pub composer: Option<Box<Composer>>,
}

/// Puts one page together.
pub(crate) struct Composer {
    page: Page,
    host: Rc<Host>,
    w: Rc<Worker>,
}

impl Composer {
    pub(crate) fn push(&mut self, piece: &[u8]) {
        self.page.push(piece);
    }

    pub(crate) fn pull(&mut self, out: &mut Vec<u8>, enough: usize, last: bool) -> Pull {
        self.page.pull(out, enough, last, &*self.host)
    }

    pub(crate) fn had_command(&self) -> bool {
        self.page.had_command()
    }

    pub(crate) fn included(&mut self, text: Option<Vec<u8>>) {
        self.page.included(text);
    }

    /// Gets the text of an include. `None`: it cannot be had.
    pub(crate) fn include(&self, address: String) -> Include {
        include(self.w.clone(), self.host.clone(), address)
    }
}

/// The text of an include, on its way. (In a box: a page in a page is the same future again.)
pub(crate) type Include = Pin<Box<dyn Future<Output = Option<Vec<u8>>>>>;

fn include(w: Rc<Worker>, host: Rc<Host>, address: String) -> Include {
    Box::pin(async move {
        let allowance = &host.of.allowance;
        let what = |why: &str| allowance.told.tell(|| format!("{address}, in {}: {why}", String::from_utf8_lossy(&host.seen.origin).escape_debug()));
        if host.of.depth >= DEEPEST {
            what("too many pages in each other");
            return None;
        }
        let Some(left) = allowance.left.get().checked_sub(1) else {
            what("more than max_includes");
            return None;
        };
        allowance.left.set(left);
        let now = Instant::now();
        let until = allowance.until.get().unwrap_or(now + allowance.time);
        allowance.until.set(Some(until));
        match rt::timeout(until.saturating_duration_since(now), pin!(ask(&w, &host, &address))).await {
            Ok(Ok(text)) => Some(text),
            Ok(Err(why)) => {
                what(&why);
                None
            }
            Err(_) => {
                what("more than timeout");
                None
            }
        }
    })
}

/// The request for an include.
struct Asked<'a> {
    w: &'a Worker,
    conn: &'a Rc<ClientConn>,
    req: Request<'a, 'a>,
}

impl Waiting for Asked<'_> {
    fn decide(&self, memo: &mut Memo) -> Result<Plan, Halt> {
        decide::decide(self.w, self.conn, &self.req, BodyKind::None, memo)
    }

    async fn pause(&mut self, time: Duration) -> Result<(), Broken> {
        rt::sleep(time).await;
        Ok(())
    }

    async fn body(&mut self, _: usize, _: Option<u64>, _: Duration) -> Result<Vec<u8>, Broken> {
        Ok(Vec::new())
    }
}

async fn ask(w: &Rc<Worker>, host: &Host, address: &str) -> Result<Vec<u8>, String> {
    check_request_line(b"GET", address.as_bytes()).map_err(|e| e.to_string())?;
    let headers: Vec<Header<'_>> = host.headers.iter().map(|(name, value)| Header { name, value }).collect();
    let req = Request { method: Method::Get, target: address.as_bytes(), version: Version::Http11, headers: &headers };
    let conn = &host.conn;
    let inner = Inner { depth: host.of.depth + 1, allowance: host.of.allowance.clone() };
    let came = rt::now();
    let mut memo = Memo::for_include(Arrival::new(w, conn, 0, None, came, Some(came)), inner);
    let mut asked = Asked { w, conn, req };
    let decided = match asked.decide(&mut memo) {
        Ok(plan) => Ok(plan),
        Err(halt) => decide::settle(&mut asked, halt, &mut memo, w).await.ok_or("nobody is there")?,
    };
    let most = host.of.allowance.size;
    let plan = match decided {
        Ok(plan) => plan,
        Err(Over::Reply(own)) => return own_text(&own, most),
        Err(Over::Part(_) | Over::File(_)) => return Err("a rule has refused it".into()),
    };
    let (began, route, who) = (rt::now(), plan.route, memo.client(conn));
    let from = exchange::From { peer: who.peer, client: who.as_client(), session: &conn.session, via: who.via.is_some(), first: false, last_server: None };
    let mut ex = Exchange::new(plan.head.len());
    let mut heard = Text { most, text: Vec::new(), got: Err("no answer".into()) };
    let mut never = Leaving::NEVER;
    exchange::run(&mut Nothing, &mut heard, plan, from, &mut never, w, &mut ex).await;
    access_log::count_question(w, route, &ex, rt::now() - began);
    heard.got.map(|()| heard.text)
}

/// The text of an answer that the proxy has given itself: from the cache, or of a rule.
fn own_text(own: &OwnReply, most: usize) -> Result<Vec<u8>, String> {
    let (mut room, limits) = Room::for_own(&own.bytes);
    let Ok(Status::Complete { value: resp, head_len }) = parse_response(&own.bytes, &limits, room.get()) else { return Err("no answer".into()) };
    is_text(&resp)?;
    let text = own.shared.as_deref().unwrap_or(&own.bytes[head_len..]);
    if text.len() > most { Err("larger than max_size".into()) } else { Ok(text.to_vec()) }
}

fn is_text(resp: &Response<'_, '_>) -> Result<(), String> {
    match resp.status {
        200..=299 if is_coded(resp.headers) => Err("it is compressed".into()),
        200..=299 => Ok(()),
        status => Err(format!("status {status}")),
    }
}

/// Keeps the answer to an include.
struct Text {
    most: usize,
    text: Vec<u8>,
    got: Result<(), String>,
}

impl Outlet for Text {
    async fn interim(&mut self, _: &Response<'_, '_>) -> Result<(), Gone> {
        Ok(())
    }

    fn start(&mut self, head: &Head<'_>) -> Result<(), ()> {
        self.got = is_text(&head.resp);
        Ok(())
    }

    async fn relay(&mut self, body: Body<'_>) -> Result<(), BodyError> {
        if self.got.is_err() {
            return Err(BodyError::Sink);
        }
        let Body { source, buf, kind, limits, idle, tap, .. } = body;
        let (text, most, mut tap) = (&mut self.text, self.most, tap);
        let read = exchange::read_body(source, buf, kind, limits, idle, &mut async |bytes: &[u8]| {
            if text.len() + bytes.len() > most {
                return Err(BodyError::TooLarge);
            }
            if let Some(tap) = &mut tap {
                tap(bytes);
            }
            text.extend_from_slice(bytes);
            Ok(())
        })
        .await;
        if let Err(e) = &read {
            let why = if matches!(e, BodyError::TooLarge) { "larger than max_size" } else { "it broke off" };
            self.got = Err(why.into());
        }
        read
    }

    async fn tunnel(&mut self, _: &ServerConn, _: &[u8], _: Patience, _: &Pace, _: &dyn Fn(Way, u64)) {}

    /// A page about an error, or of a rule on the answer.
    async fn answer(&mut self, bytes: Vec<u8>, _: bool, _: &Pace) -> Result<(), Gone> {
        match own_text(&OwnReply::of(bytes, false), self.most) {
            Ok(text) => (self.text, self.got) = (text, Ok(())),
            Err(why) => self.got = Err(why),
        }
        Ok(())
    }
}

impl Variables for Host {
    /// The variables of nginx for a request, and the names that CGI has for them.
    fn get(&self, name: &str) -> Option<Vec<u8>> {
        let Seen { method, origin, host, headers } = &self.seen;
        let (path, query) = origin.split_at(origin.iter().position(|b| *b == b'?').unwrap_or(origin.len()));
        let query = query.get(1..).unwrap_or_default();
        let field = |wanted: &str| {
            // (`X_Foo` is not `X-Foo`, of which the rules speak, and it is nothing here, as in nginx.)
            let is_it = |name: &[u8]| name.len() == wanted.len() && name.iter().zip(wanted.bytes()).all(|(a, b)| if b == b'_' { *a == b'-' } else { a.eq_ignore_ascii_case(&b) });
            headers.iter().find(|(name, _)| is_it(name)).map(|(_, value)| value.clone())
        };
        let value = match name {
            "uri" | "document_uri" | "DOCUMENT_URI" => crate::signed::as_nginx_reads(path),
            "request_uri" | "REQUEST_URI" => origin.clone(),
            "args" | "query_string" | "QUERY_STRING" => query.to_vec(),
            "host" | "HTTP_HOST" => host_without_port(host).to_ascii_lowercase(),
            "scheme" | "REQUEST_SCHEME" => (if self.conn.https() { b"https".as_slice() } else { b"http" }).to_vec(),
            "remote_addr" | "REMOTE_ADDR" => self.conn.peer.ip()?.to_canonical().to_string().into_bytes(),
            "request_method" | "REQUEST_METHOD" => method.clone(),
            "date_gmt" | "DATE_GMT" => {
                let mut text = String::new();
                uniproxy_time::Format::new("%A, %d-%b-%Y %H:%M:%S GMT").ok()?.render(unix_now() as i64, 0, uniproxy_time::Zone::UTC, &mut text);
                text.into_bytes()
            }
            _ => {
                if let Some(parameter) = name.strip_prefix("arg_") {
                    let mut all = query.split(|b| *b == b'&').map(|one| one.split_at(one.iter().position(|b| *b == b'=').unwrap_or(one.len())));
                    all.find(|(name, _)| name.eq_ignore_ascii_case(parameter.as_bytes()))?.1.strip_prefix(b"=")?.to_vec()
                } else if let Some(cookie) = name.strip_prefix("cookie_") {
                    let headers: Vec<Header<'_>> = headers.iter().map(|(name, value)| Header { name, value }).collect();
                    crate::signed::cookies(&headers, cookie).next()?.to_vec()
                } else {
                    return field(name.strip_prefix("http_")?);
                }
            }
        };
        Some(value)
    }
}
