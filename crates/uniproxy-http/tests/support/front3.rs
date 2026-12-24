//! The endpoint of the proxy for HTTP/3.

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use uniproxy_http::{HttpService, Worker, serve_http3};
use uniproxy_io::sock::ListenOpts;
use uniproxy_quic::{Listener, Settings};
use uniproxy_rt::{self as rt, ThreadCtx};
use uniproxy_tls::{CertStore, server_config};

/// Serves `svc` over HTTP/3 on a fresh port of this thread, with a certificate for `names`.
pub fn front3(svc: &Arc<HttpService>, names: &[&str], log: Option<uniproxy_log::LogHandle>, settings: Settings) -> SocketAddr {
    let mut store = CertStore::new();
    for n in names {
        let ck = rcgen::generate_simple_self_signed(vec![n.to_string()]).unwrap();
        store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    }
    let tls = server_config(Arc::new(store), &[b"h3"]).unwrap();
    let listener = Listener::open(([127, 0, 0, 1], 0).into(), 1, &ListenOpts::default(), tls, settings).unwrap();
    let worker = Rc::new(Worker::new(svc.clone(), 0, log.map(|l| vec![l])));
    rt::spawn(serve_http3(&listener, &ThreadCtx { index: 0, threads: 1 }, worker).unwrap());
    listener.local_addr()
}
