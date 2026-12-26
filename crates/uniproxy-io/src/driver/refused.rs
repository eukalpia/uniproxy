//! A socket that the system does not watch: there is no memory for it, or the user has too many (Linux
//! `fs.epoll.max_user_watches`). Nobody would tell when it is ready, so every operation that would
//! have to wait fails with that error, and none of them waits for ever.

use std::io;
use std::os::fd::RawFd;

use crate::flow::Over;

use super::{Completion, Driver, FdState, Op, ReadOp, WriteOp, key};

impl Driver {
    /// Has the poller watch `fd` from now on.
    pub(super) fn register(&mut self, fd: RawFd) -> io::Result<()> {
        let i = fd as usize;
        if i >= self.fds.len() {
            self.fds.resize_with(i + 1, FdState::default);
        }
        let st = &mut self.fds[i];
        if st.refused != 0 {
            return Err(io::Error::from_raw_os_error(std::mem::take(&mut st.refused)));
        }
        self.poller.register(fd, key(fd, st.gen_))?;
        st.registered = true;
        // Optimistic: try the syscall first; EAGAIN will clear the flag.
        st.readable = true;
        st.writable = true;
        Ok(())
    }

    /// The poller has found out later that the system does not watch `fd`: what still waits, waits for
    /// nothing.
    pub(super) fn is_refused(&mut self, fd: RawFd, code: i32) {
        // It may watch one direction of the two.
        let _ = self.poller.deregister(fd);
        let st = &mut self.fds[fd as usize];
        st.registered = false;
        let (read, write, leaving) = (st.read.take(), st.write.take(), st.leaving.take());
        if matches!(read, Some(ReadOp::Ready(_))) || matches!(write, Some(WriteOp::Ready(_))) {
            st.refused = code;
        }
        let why = || io::Error::from_raw_os_error(code);
        if let Some(op) = read {
            self.refuse_read(op, why());
        }
        if let Some(op) = write {
            self.refuse_write(op, why());
        }
        self.ready.extend(leaving.map(|token| Completion { token, op: Op::Left }));
    }

    pub(super) fn refuse_read(&mut self, op: ReadOp, e: io::Error) {
        let (token, op) = match op {
            ReadOp::Accept(token) => (token, Op::Accept(Err(e))),
            ReadOp::Recv { token, buf, .. } => (token, Op::Recv(Err(e), buf)),
            ReadOp::Datagrams { token, buf, .. } => (token, Op::Datagrams(Err(e), buf)),
            // (Who reads now hears of it.)
            ReadOp::Ready(token) => (token, Op::Ready),
            ReadOp::Flow { flow, .. } => return self.wake(flow.ends(Over::SourceLost)),
        };
        self.ready.push(Completion { token, op });
    }

    pub(super) fn refuse_write(&mut self, op: WriteOp, e: io::Error) {
        let (token, op) = match op {
            WriteOp::Ready(token) => (token, Op::Ready),
            WriteOp::Send(token, buf) => (token, Op::Send(Err(e), buf)),
            WriteOp::Connect(token) => (token, Op::Connect(Err(e))),
            WriteOp::Flow(p) => return self.wake(p.flow.ends(Over::SinkLost)),
            WriteOp::Posted(_, None) => return,
            WriteOp::Posted(_, Some(next)) => return self.refuse_write(*next, e),
        };
        self.ready.push(Completion { token, op });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    use uniproxy_buf::{Buf, BufPool};

    use crate::sock::Sock;

    fn pair() -> (Sock, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let ours = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        ours.set_nonblocking(true).unwrap();
        (Sock::from(OwnedFd::from(ours)), l.accept().unwrap().0)
    }

    fn room() -> Buf {
        BufPool::new(64, 1).get()
    }

    /// What comes within a second.
    fn next(driver: &mut Driver) -> Vec<Completion> {
        let mut out = Vec::new();
        for _ in 0..20 {
            driver.poll(Some(Duration::from_millis(50)), &mut out).unwrap();
            if !out.is_empty() {
                break;
            }
        }
        out
    }

    #[test]
    fn nothing_waits_for_a_socket_that_the_system_does_not_watch() {
        let mut driver = Driver::new().unwrap();
        let (s, mut peer) = pair();
        driver.poller.is_full = true;
        driver.recv(&s, room(), 1);
        let got = next(&mut driver);
        assert!(matches!(&got[..], [Completion { token: 1, op: Op::Recv(Err(_), _) }]), "{got:?}");
        // As soon as there is room again it is as if nothing had been.
        driver.poller.is_full = false;
        driver.recv(&s, room(), 2);
        let mut out = Vec::new();
        driver.poll(Some(Duration::ZERO), &mut out).unwrap();
        assert!(out.is_empty(), "{out:?}");
        peer.write_all(b"now").unwrap();
        let got = next(&mut driver);
        assert!(matches!(&got[..], [Completion { token: 2, op: Op::Recv(Ok(3), _) }]), "{got:?}");
    }

    #[test]
    fn a_listener_that_is_not_watched_tells_it_and_takes_connections_later() {
        let mut driver = Driver::new().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let addr = l.local_addr().unwrap();
        let l = Sock::from(OwnedFd::from(l));
        driver.poller.is_full = true;
        driver.accept(&l, 1);
        let got = next(&mut driver);
        assert!(matches!(&got[..], [Completion { token: 1, op: Op::Accept(Err(_)) }]), "{got:?}");
        driver.poller.is_full = false;
        driver.accept(&l, 2);
        let _client = TcpStream::connect(addr).unwrap();
        let got = next(&mut driver);
        assert!(matches!(&got[..], [Completion { token: 2, op: Op::Accept(Ok(taken)) }] if taken.len() == 1), "{got:?}");
    }

    /// Who reads by itself and waits in between gets the error as well, instead of trying again and again.
    #[test]
    fn who_waits_to_read_or_to_write_hears_of_it() {
        let mut driver = Driver::new().unwrap();
        let (s, _peer) = pair();
        driver.poller.is_full = true;
        let mut turns = 0;
        let e = loop {
            let nothing = |_: std::os::fd::BorrowedFd<'_>| Err::<(), _>(io::ErrorKind::WouldBlock.into());
            match if turns % 2 == 0 { driver.read_now(&s, nothing) } else { driver.write_now(&s, nothing) } {
                Some(r) => break r.unwrap_err(),
                None => driver.readable(&s, turns),
            }
            assert!(matches!(&next(&mut driver)[..], [Completion { op: Op::Ready, .. }]));
            turns += 1;
            assert!(turns < 3, "it goes on for ever");
        };
        assert_ne!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
        // Another socket that gets the number starts anew.
        driver.deregister(&s);
        driver.poller.is_full = false;
        assert!(matches!(driver.send_now(&s, b"x"), Some(Ok(1))));
    }

    #[test]
    fn a_connection_is_not_begun_that_nobody_would_see_open() {
        let mut driver = Driver::new().unwrap();
        // (An address that does not answer: the connection stays under way.)
        let to = std::net::SocketAddr::from(([192, 0, 2, 1], 9));
        let s = crate::sock::tcp_for(&to).unwrap();
        driver.poller.is_full = true;
        driver.connect(&s, to.into(), 5);
        let got = next(&mut driver);
        assert!(matches!(&got[..], [Completion { token: 5, op: Op::Connect(Err(_)) }]), "{got:?}");
    }
}
