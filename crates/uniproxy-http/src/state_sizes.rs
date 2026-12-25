//! How large the state of a request is while it waits. Every open connection holds it, and an
//! `.await` may copy the state of what it waits for: what grows here costs all of them. When a
//! limit is passed, box the rare path that did it, or pass a large future on by `pin!`.

use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_rt::TcpStream;
use uniproxy_tls::TlsStream;

use crate::client_conn::ClientConn;
use crate::h1::{Line, serve_connection, serve_requests};
use crate::io::{Idle, read_head, send};
use crate::server_conn::ServerConn;
use crate::service::Worker;

fn step<'a, F>(_: impl FnOnce(&'a ServerConn, Buf, &'a mut Option<Buf>, Idle<'a>) -> F) -> usize {
    size_of::<F>()
}

fn connection<'a, C, F>(_: impl FnOnce(C, ClientConn, &'a Rc<Worker>) -> F) -> usize {
    size_of::<F>()
}

fn requests<'a, C: 'a, F>(_: impl FnOnce(&'a mut Line<C>, &'a Rc<Worker>) -> F) -> usize {
    size_of::<F>()
}

#[test]
fn the_state_of_a_connection_stays_small() {
    for (what, size, most) in [
        ("sending to a server", step(|s, buf, _, idle| send(s, buf, idle)), 1500),
        ("reading a head from it", step(|s, _, buf, _| read_head(s, buf, 1, Duration::ZERO)), 1500),
        ("a connection that rests", connection(|c: TcpStream, conn, w| serve_connection(c, None, conn, w)), 1200),
        ("the same with TLS", connection(|c: TlsStream, conn, w| serve_connection(c, None, conn, w)), 1700),
        ("its requests", requests(|l: &mut Line<TcpStream>, w| serve_requests(l, w)), 4400),
        ("the same with TLS", requests(|l: &mut Line<TlsStream>, w| serve_requests(l, w)), 4400),
    ] {
        assert!(size <= most, "{what}: {size} bytes, at most {most}");
    }
}
