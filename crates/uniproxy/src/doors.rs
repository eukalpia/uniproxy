//! Where the clients of the sites come in: every address of `listen.http`, of `listen.https` and of each
//! of `listen.more`.

use std::rc::Rc;
use std::sync::Arc;

use uniproxy_config::model::{Address, ListenOptions};
use uniproxy_core::sockets::Socket;
use uniproxy_core::tcp::Passed;
use uniproxy_http::{Entrance, FrontId, HttpService, TlsConfigs, Worker, serve_http_with, serve_https_with, serve_more, take_over};
use uniproxy_rt::{self as rt, Runtime, SharedListener, ThreadCtx};

use crate::tcp_listeners::listen;

/// One address.
#[derive(Clone)]
pub(crate) struct Door {
    front: FrontId,
    shared: SharedListener,
    /// `None`: its clients speak plain HTTP.
    tls: Option<Arc<TlsConfigs>>,
    own: Entrance,
}

impl Door {
    /// Opens the addresses of a frontend, or takes over those that the master has opened. `first`: its
    /// first address.
    pub(crate) fn open(runtime: &Runtime, front: FrontId, first: &Address, opts: &ListenOptions, tls: Option<TlsConfigs>) -> Result<Vec<Door>, String> {
        let own = Entrance { proxy_protocol: opts.proxy_protocol.clone(), idle_ping: opts.idle_ping, proto: opts.proto, socket: None };
        let tls = tls.map(Arc::new);
        opts.all(first).map(|address| Ok(Door { front, shared: listen(runtime, address, opts)?, tls: tls.clone(), own: own.clone() })).collect()
    }

    /// Each of `doors`, which are of the frontend `name`, is counted by itself, if `opts` say so. (Of
    /// several addresses the numbers go on from that of the first.)
    pub(crate) fn count(doors: &mut [Door], name: &str, opts: &ListenOptions, svc: &mut HttpService) {
        for (i, door) in doors.iter_mut().enumerate().filter(|_| opts.socket_stats) {
            let socket = Arc::new(Socket::new(name, opts.names.name.as_deref(), opts.names.id + i as u32, door.address()));
            svc.count_socket(socket.clone());
            door.own.socket = Some(socket);
        }
    }

    pub(crate) fn address(&self) -> uniproxy_addr::Addr {
        self.shared.local_addr()
    }

    /// `shutdown frontend` closes it.
    pub(crate) fn attach_to(&self, svc: &HttpService) {
        svc.attach_listener(self.front, self.shared.close_handle());
    }

    /// Takes over a client that a TCP listener gives to its frontend. False: the frontend takes nobody any more.
    pub(crate) async fn take_over(&self, passed: Passed, worker: Rc<Worker>) -> bool {
        take_over(self.front, passed, worker, self.tls.clone(), &self.own).await
    }

    /// The number of its frontend, by which `pass` of a TCP listener names it.
    pub(crate) fn number(&self) -> usize {
        self.front.index()
    }

    /// Takes the share of this thread in its clients.
    pub(crate) fn serve(&self, ctx: &ThreadCtx, worker: Rc<Worker>) {
        let (accept, own) = (self.shared.local(ctx), self.own.clone());
        match (self.front, &self.tls) {
            (FrontId::HTTP, _) => _ = rt::spawn(serve_http_with(accept, worker, own)),
            (FrontId::HTTPS, Some(tls)) => _ = rt::spawn(serve_https_with(accept, worker, tls.clone(), own)),
            (front, tls) => _ = rt::spawn(serve_more(front, accept, worker, tls.clone(), own)),
        }
    }
}
