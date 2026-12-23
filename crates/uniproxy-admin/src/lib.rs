//! The admin endpoint: `/metrics` (Prometheus), `/stats.json`, `/stats.csv`, `/healthz`, the web
//! dashboard at `/ui`, and `POST /api` — the HAProxy runtime API (stats-socket commands,
//! `;`-separated, in the body). It shows the sites and the TCP listeners alike.
//!
//! Reads are unauthenticated (like HAProxy's stats socket on localhost): bind it to a loopback
//! or internal address. Commands that change state need `api.token` in the config and
//! `Authorization: Bearer <token>`; without them the API runs at level `user` (show only).
//! Runs on one thread; a snapshot sums every thread's counters, off the request hot path.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod api;
mod pages;
mod request;

use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::lists::Lists;
use uniproxy_buf::Buf;
use uniproxy_core::names::Resolver;
use uniproxy_core::overview::Overview;
use uniproxy_rt::{self as rt, LocalAccept, TcpStream};
use uniproxy_stats::Snapshot;
use uniproxy_stick::StickTable;

/// What the endpoint shows and controls.
pub struct Admin {
    /// The sites and the TCP listeners.
    pub proxies: Vec<Overview>,
    /// Stick tables by name.
    pub tables: Arc<HashMap<String, Arc<StickTable>>>,
    /// When the clock of the tables' entries began.
    pub tables_epoch: Instant,
    /// Maps and the files of ACLs.
    pub lists: Arc<Lists>,
    /// The DNS servers behind the names of servers.
    pub resolvers: Vec<Resolver>,
    /// Lifts the runtime API to the admin level; `None`: it only shows.
    pub token: Option<String>,
    pub threads: usize,
    pub max_connections: u32,
    pub started: Instant,
}

impl Admin {
    /// The statistics of everything as one.
    fn snapshot(&self) -> Snapshot {
        let mut all = Snapshot::default();
        for p in &self.proxies {
            all.append(p.snapshot());
        }
        all
    }
}

/// Clients served at once. Whoever keeps connections open here must not use up the descriptors
/// that the proxy needs.
const MAX_CLIENTS: usize = 256;

/// How long a client may take to receive its answer.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves `admin` until accepting fails.
pub async fn serve(accept: impl Into<LocalAccept>, admin: Admin) {
    let (accept, admin, clients) = (accept.into(), Rc::new(admin), Rc::new(Cell::new(0)));
    while let Ok((s, _)) = accept.accept().await {
        if let Some(place) = Place::take(&clients) {
            let admin = admin.clone();
            rt::spawn(async move {
                answer(&s, &admin).await;
                drop(place);
            });
        }
    }
}

/// One of the [`MAX_CLIENTS`] places.
struct Place(Rc<Cell<usize>>);

impl Place {
    fn take(clients: &Rc<Cell<usize>>) -> Option<Place> {
        let free = clients.get() < MAX_CLIENTS;
        free.then(|| {
            clients.set(clients.get() + 1);
            Place(clients.clone())
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

async fn answer(s: &TcpStream, admin: &Admin) {
    let reply = match request::read(s).await {
        Ok(request) => pages::reply(admin, &request),
        Err(request::Unread::Gone) => return,
        Err(request::Unread::Bad(why)) => pages::bad_request(why),
    };
    let _ = rt::timeout(SEND_TIMEOUT, s.send_all(Buf::from_vec(reply.into_bytes()))).await;
}
