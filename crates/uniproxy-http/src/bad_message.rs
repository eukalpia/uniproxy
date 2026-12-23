//! Messages that cannot be parsed, kept for `show errors`: the last bad request that each frontend
//! has seen, and the last bad response of each backend.

use uniproxy_addr::Addr;
use uniproxy_h1::{H1Error, Limits, parse_request, parse_response};
use uniproxy_stats::errors::{self, Bad, Side};

use crate::client_conn::ClientConn;
use crate::fields::Room;
use crate::service::Worker;

/// The client has sent `head`, in which `error` was found.
#[cold]
pub(crate) fn request(w: &Worker, conn: &ClientConn, head: &[u8], error: H1Error) {
    let limits = &w.svc.limits;
    errors::record(w.svc.gate(conn.tls.is_some()).name(), Side::Request, || Bad {
        message: head,
        position: bad_line(head, |n| parse_request(&head[..n], limits, Room::within(&head[..n], limits).get()).is_err()),
        reason: error.to_string(),
        client: conn.peer.to_string(),
        server: None,
    });
}

/// `server` of the route has answered a request of `client` with `head`, in which `error` was
/// found.
#[cold]
pub(crate) fn response(w: &Worker, route: usize, (client, server): (Addr, &str), head: &[u8], limits: &Limits, error: H1Error) {
    errors::record(&w.svc.route_names[route], Side::Response, || Bad {
        message: head,
        position: bad_line(head, |n| parse_response(&head[..n], limits, Room::within(&head[..n], limits).get()).is_err()),
        reason: error.to_string(),
        client: client.to_string(),
        server: Some(server.to_string()),
    });
}

/// Where the line begins that makes `head` bad: with it `is_bad` says so of the first bytes, and
/// without it does not. Half of what is left can be ruled out each time. A head that is bad only as
/// a whole, for what it lacks, gives its end.
fn bad_line(head: &[u8], is_bad: impl Fn(usize) -> bool) -> usize {
    let (mut good, mut bad) = (0, head.len());
    while bad - good > 1 {
        let middle = good + (bad - good) / 2;
        if is_bad(middle) { bad = middle } else { good = middle }
    }
    head[..good].iter().rposition(|&b| b == b'\n').map_or(0, |end| end + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_position_is_the_line_that_is_wrong() {
        let limits = Limits::default();
        let line = |head: &str| {
            let of = |n: usize| parse_request(&head.as_bytes()[..n], &limits, Room::within(&head.as_bytes()[..n], &limits).get()).is_err();
            let at = bad_line(head.as_bytes(), of);
            head[at..].lines().next().unwrap().to_string()
        };
        assert_eq!(line("GET / HTTP/1.1\r\nHost: a\r\nBad\0Name: x\r\nX: y\r\n\r\n"), "Bad\0Name: x");
        assert_eq!(line("GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n"), "Host: a");
        assert_eq!(line("G@T / HTTP/1.1\r\nHost: a\r\n\r\n"), "G@T / HTTP/1.1");
        assert_eq!(line("GET / HTTP/1.1\r\nX: y\r\n\r\n"), "", "no Host: known at the end");
    }
}
