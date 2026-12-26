use std::cell::Cell;
use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_rt::{self as rt, AsyncStream, TcpListener, TcpStream};

fn local() -> std::net::SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn echo_server(l: TcpListener) {
    loop {
        let Ok((s, _)) = l.accept().await else { return };
        rt::spawn(async move {
            let mut buf = rt::buf_pool().get();
            loop {
                let (r, b) = s.recv(buf).await;
                buf = b;
                match r {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                let (r, b) = s.send_all(buf).await;
                buf = b;
                buf.clear();
                if r.is_err() {
                    return;
                }
            }
        });
    }
}

/// Sends `msg` and reads the echo concurrently (a sequential send-then-read would
/// deadlock once the message exceeds the socket buffers).
async fn roundtrip(addr: std::net::SocketAddr, msg: Vec<u8>) -> Vec<u8> {
    let c = Rc::new(TcpStream::connect(addr).await.unwrap());
    let want = msg.len();
    let writer = c.clone();
    rt::spawn(async move {
        let (r, _) = writer.send_all(Buf::from_vec(msg)).await;
        r.unwrap();
    });
    let mut got = Vec::new();
    let mut buf = rt::buf_pool().get();
    while got.len() < want {
        let (r, b) = c.recv(buf).await;
        buf = b;
        assert!(r.unwrap() > 0, "early eof");
        got.extend_from_slice(buf.as_slice());
        buf.clear();
    }
    got
}

#[test]
fn echo_roundtrip() {
    rt::block_on(async {
        let l = TcpListener::bind(local()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(echo_server(l));
        assert_eq!(roundtrip(addr, b"hello".to_vec()).await, b"hello");
    });
}

#[test]
fn large_echo_crosses_many_buffers() {
    rt::block_on(async {
        let l = TcpListener::bind(local()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(echo_server(l));
        let msg: Vec<u8> = (0..4_000_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(roundtrip(addr, msg.clone()).await, msg);
    });
}

#[test]
fn hundred_concurrent_clients() {
    rt::block_on(async {
        let l = TcpListener::bind(local()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(echo_server(l));
        let done = Rc::new(Cell::new(0));
        for i in 0..100u32 {
            let done = done.clone();
            rt::spawn(async move {
                let msg = vec![(i % 256) as u8; 1024];
                assert_eq!(roundtrip(addr, msg.clone()).await, msg);
                done.set(done.get() + 1);
            });
        }
        while done.get() < 100 {
            rt::sleep(Duration::from_millis(5)).await;
        }
    });
}

#[test]
fn connect_refused_is_an_error() {
    rt::block_on(async {
        let addr = TcpListener::bind(local()).unwrap().local_addr().unwrap();
        let e = TcpStream::connect(addr).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
    });
}

/// Polls `f` exactly once, then drops it.
struct PollOnce<F>(Option<Pin<Box<F>>>);
impl<F: Future> Future for PollOnce<F> {
    type Output = bool; // true if it completed on the first poll
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<bool> {
        let mut f = self.0.take().unwrap();
        Poll::Ready(f.as_mut().poll(cx).is_ready())
    }
}

#[test]
fn dropped_recv_cancels_and_stream_still_works() {
    rt::block_on(async {
        let l = TcpListener::bind(local()).unwrap();
        let addr = l.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let (s, _) = l.accept().await.unwrap();
        // Start a recv and abandon it before any data arrives.
        let completed = PollOnce(Some(Box::pin(s.recv(rt::buf_pool().get())))).await;
        assert!(!completed);
        use std::io::Write;
        client.write_all(b"after").unwrap();
        let (r, b) = s.recv(rt::buf_pool().get()).await;
        assert_eq!(r.unwrap(), 5);
        assert_eq!(b.as_slice(), b"after");
    });
}

#[test]
fn many_dropped_ops_do_not_break_the_runtime() {
    rt::block_on(async {
        let l = TcpListener::bind(local()).unwrap();
        let addr = l.local_addr().unwrap();
        let _client = std::net::TcpStream::connect(addr).unwrap();
        let (s, _) = l.accept().await.unwrap();
        for _ in 0..1000 {
            let r = rt::timeout(Duration::ZERO, s.recv(rt::buf_pool().get())).await;
            assert!(r.is_err());
        }
        // Still able to accept and serve.
        rt::spawn(echo_server(l));
        assert_eq!(roundtrip(addr, b"ok".to_vec()).await, b"ok");
    });
}

#[test]
fn abort_stops_task() {
    rt::block_on(async {
        let ran_after_abort = Rc::new(Cell::new(false));
        let flag = ran_after_abort.clone();
        let h = rt::spawn(async move {
            rt::sleep(Duration::from_millis(50)).await;
            flag.set(true);
        });
        h.abort();
        rt::sleep(Duration::from_millis(100)).await;
        assert!(!ran_after_abort.get());
    });
}

#[test]
fn dropping_join_handle_does_not_cancel() {
    rt::block_on(async {
        let ran = Rc::new(Cell::new(false));
        let flag = ran.clone();
        let _ = rt::spawn(async move { flag.set(true) });
        rt::sleep(Duration::from_millis(10)).await;
        assert!(ran.get());
    });
}

#[test]
fn block_on_returns_value() {
    assert_eq!(rt::block_on(async { 42 }), 42);
}

/// A future that is woken from another OS thread.
struct External {
    done: Arc<AtomicBool>,
    started: bool,
}
impl Future for External {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.done.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        if !self.started {
            self.started = true;
            let w = cx.waker().clone();
            let d = self.done.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                d.store(true, Ordering::Release);
                w.wake();
            });
        }
        Poll::Pending
    }
}

#[test]
fn wake_from_other_thread() {
    let start = std::time::Instant::now();
    rt::block_on(async {
        let done = Arc::new(AtomicBool::new(false));
        // Also from a spawned task, not just the main future.
        let d2 = done.clone();
        let fin = Rc::new(Cell::new(false));
        let f2 = fin.clone();
        rt::spawn(async move {
            External { done: d2, started: false }.await;
            f2.set(true);
        });
        External { done, started: false }.await;
        while !fin.get() {
            rt::sleep(Duration::from_millis(1)).await;
        }
    });
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn waker_outliving_runtime_is_harmless() {
    let mut saved: Option<Waker> = None;
    rt::block_on(async {
        std::future::poll_fn(|cx| {
            saved = Some(cx.waker().clone());
            Poll::Ready(())
        })
        .await;
    });
    saved.unwrap().wake();
}

#[test]
#[should_panic]
fn spawn_outside_runtime_panics() {
    rt::spawn(async {});
}

#[test]
fn shutdown_write_sends_eof_but_keeps_reading() {
    use std::io::{Read, Write};
    rt::block_on(async {
        let l = TcpListener::bind(local()).unwrap();
        let addr = l.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut c = std::net::TcpStream::connect(addr).unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).unwrap(); // returns at the server's EOF
            assert_eq!(got, b"bye");
            c.write_all(b"late").unwrap();
            c.local_addr().unwrap()
        });
        let (s, peer) = l.accept().await.unwrap();
        assert_eq!(s.peer_addr().ok(), peer.inet());
        let (r, _) = s.send_all(Buf::from_vec(b"bye".to_vec())).await;
        r.unwrap();
        s.shutdown_write().unwrap();
        let mut got = Vec::new();
        let mut buf = rt::buf_pool().get();
        loop {
            let (r, b) = s.recv(buf).await;
            buf = b;
            if r.unwrap() == 0 {
                break;
            }
            got.extend_from_slice(buf.as_slice());
            buf.clear();
        }
        assert_eq!(got, b"late");
        assert_eq!(Some(client.join().unwrap()), peer.inet());
    });
}

#[test]
fn a_peer_that_leaves_is_noticed_by_whoever_waits_for_something_else() {
    rt::block_on(async {
        let l = TcpListener::bind(local()).unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        let mut leaving = s.leaving();
        let (r, _) = client.send_all(Buf::from_vec(b"words".to_vec())).await;
        r.unwrap();
        for _ in 0..2 {
            // Given up and taken up again.
            assert!(rt::timeout(Duration::from_millis(30), &mut leaving).await.is_err(), "it is still there");
        }
        drop(s.leaving());
        drop(client);
        rt::timeout(Duration::from_secs(5), &mut leaving).await.expect("it has left");
        assert!(s.has_left());
        assert!(rt::timeout(Duration::from_millis(10), &mut leaving).await.is_err(), "told once");
        let (r, b) = s.recv(rt::buf_pool().get()).await;
        assert_eq!((r.unwrap(), b.as_slice()), (5, &b"words"[..]));
    });
}

#[test]
fn a_panicking_task_is_isolated_and_the_runtime_keeps_serving() {
    rt::block_on(async {
        let l = TcpListener::bind(local()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(echo_server(l));
        // A bug in one connection's code panics...
        rt::spawn(async {
            rt::sleep(Duration::from_millis(5)).await;
            panic!("simulated bug in one request handler");
        });
        rt::sleep(Duration::from_millis(20)).await;
        // ...the thread and its other tasks are unaffected.
        assert_eq!(roundtrip(addr, b"still alive".to_vec()).await, b"still alive");
        assert!(rt::panicked_tasks() >= 1);
    });
}

/// Work that nobody would begin again begins again by itself, after a pause, until it is done.
#[test]
fn what_must_go_on_goes_on_after_a_panic() {
    let ((), lines) = rt::note::capture(|| {
        rt::block_on(async {
            let runs = std::cell::RefCell::new(Vec::new());
            let task = || async {
                runs.borrow_mut().push(rt::now());
                rt::sleep(Duration::from_millis(1)).await;
                assert!(runs.borrow().len() >= 3, "simulated bug");
            };
            rt::keep_running("the check of a", Duration::from_millis(20), task).await;
            let runs = runs.into_inner();
            assert_eq!(runs.len(), 3);
            assert!(runs.windows(2).all(|w| w[1] - w[0] >= Duration::from_millis(20)), "{runs:?}");
            assert_eq!(rt::panicked_tasks(), 2);
        });
    });
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("the check of a has stopped"), "{lines:?}");
}

/// Panics when it is dropped, once `armed`.
struct Bad(std::rc::Rc<std::cell::Cell<bool>>);

impl Drop for Bad {
    fn drop(&mut self) {
        assert!(!self.0.get(), "simulated bug in a destructor");
    }
}

/// A future that holds its [`Bad`] until it is dropped itself.
struct Holds {
    _until: Bad,
    says: std::task::Poll<()>,
}

impl Future for Holds {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        self.says
    }
}

#[test]
fn a_destructor_that_panics_ends_its_task_alone() {
    rt::block_on(async {
        let armed = || std::rc::Rc::new(std::cell::Cell::new(true));
        // At the end of the task, and when it is broken off.
        rt::spawn(Holds { _until: Bad(armed()), says: std::task::Poll::Ready(()) });
        let waits = rt::spawn(Holds { _until: Bad(armed()), says: std::task::Poll::Pending });
        rt::sleep(Duration::from_millis(5)).await;
        assert_eq!(rt::panicked_tasks(), 1);
        waits.abort();
        assert_eq!(rt::panicked_tasks(), 2);
        let done = std::rc::Rc::new(std::cell::Cell::new(false));
        let tells = done.clone();
        rt::spawn(async move { tells.set(true) });
        rt::sleep(Duration::from_millis(5)).await;
        assert!(done.get());
    });
}

/// What has ended by itself is not begun again for the sake of its destructor.
#[test]
fn what_must_go_on_survives_a_destructor_that_panics() {
    let ((), lines) = rt::note::capture(|| {
        rt::block_on(async {
            let armed = std::rc::Rc::new(std::cell::Cell::new(true));
            let runs = std::cell::Cell::new(0);
            let task = || {
                runs.set(runs.get() + 1);
                Holds { _until: Bad(armed.clone()), says: std::task::Poll::Ready(()) }
            };
            rt::keep_running("the check of a", Duration::from_millis(1), task).await;
            assert_eq!((runs.get(), rt::panicked_tasks()), (1, 1));
        });
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn datagrams_come_one_by_one_and_only_from_the_peer() {
    rt::block_on(async {
        let server = std::net::UdpSocket::bind(local()).unwrap();
        let s = rt::UdpSocket::connect(server.local_addr().unwrap()).unwrap();
        s.send(Buf::from_vec(b"question".to_vec())).await.0.unwrap();
        let mut got = [0u8; 64];
        let (n, from) = server.recv_from(&mut got).unwrap();
        assert_eq!((&got[..n], from), (&b"question"[..], s.local_addr().unwrap()));

        let stranger = std::net::UdpSocket::bind(local()).unwrap();
        stranger.send_to(b"forged", from).unwrap();
        for part in [&b"one"[..], b"", b"three"] {
            server.send_to(part, from).unwrap();
        }
        for part in [&b"one"[..], b"", b"three"] {
            let (r, b) = rt::timeout(Duration::from_secs(5), s.recv(rt::buf_pool().get())).await.unwrap();
            assert_eq!((r.unwrap(), b.as_slice()), (part.len(), part));
        }
    });
}

/// Datagrams to a socket nobody reads are taken as fast as they are sent.
#[test]
fn a_task_that_can_always_send_lets_the_others_run() {
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = sink.local_addr().unwrap();
    rt::block_on(async move {
        let sent = Rc::new(Cell::new(0));
        let counter = sent.clone();
        rt::spawn(async move {
            let s = rt::UdpSocket::connect(to).unwrap();
            let mut buf = Buf::from_vec(b"x".to_vec());
            loop {
                buf = s.send(buf).await.1;
                counter.set(counter.get() + 1);
            }
        });
        rt::sleep(Duration::from_millis(1)).await;
        assert!(sent.get() > 0);
    });
}

/// Rules, limits and logs know a client of IPv4 by one address, whatever it connects to.
#[test]
fn a_client_of_ipv4_on_a_socket_of_both_versions_has_its_own_address() {
    rt::block_on(async {
        let both = ListenOpts { v6only: Some(false), ..ListenOpts::default() };
        let l = TcpListener::from_sock(sock::open("[::]:0".parse().unwrap(), 1, &both).unwrap().remove(0));
        let port = l.local_addr().unwrap().port();
        for (to, ipv4) in [("127.0.0.1", true), ("[::1]", false)] {
            let c = TcpStream::connect(format!("{to}:{port}").parse::<std::net::SocketAddr>().unwrap()).await.unwrap();
            let (s, peer) = l.accept().await.unwrap();
            assert_eq!((peer.ip().unwrap().is_ipv4(), s.bound_to().unwrap().ip().unwrap().is_ipv4()), (ipv4, ipv4), "{to}: {peer}");
            drop(c);
        }
    });
}

/// Runs `f` as one of many tasks, so that what it sends goes out with what the others send.
async fn in_a_batch<T: 'static>(f: impl Future<Output = T> + 'static) -> T {
    for _ in 0..16 {
        rt::spawn(async {
            for _ in 0..100_000 {
                rt::yield_now().await;
            }
        });
    }
    let (result, done) = (Rc::new(Cell::new(None)), Rc::new(Cell::new(false)));
    let (to, over) = (result.clone(), done.clone());
    rt::spawn(async move {
        rt::yield_now().await;
        to.set(Some(f.await));
        over.set(true);
    });
    while !done.get() {
        rt::sleep(Duration::from_millis(1)).await;
    }
    result.take().expect("it is done")
}

#[test]
fn what_is_posted_goes_before_what_is_sent_after_it() {
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let at = l.local_addr().unwrap();
        let reader = std::thread::spawn(move || {
            let mut all = Vec::new();
            std::net::TcpStream::connect(at).unwrap().read_to_end(&mut all).unwrap();
            all
        });
        let (s, _) = l.accept().await.unwrap();
        in_a_batch(async move {
            let piece = |b: u8, n: usize| Buf::from_vec(vec![b; n]);
            // More than the socket takes at once, and all three ways to send behind it.
            s.post(piece(b'a', 4_000_000)).expect("nothing is under way");
            assert!(s.has_posted());
            assert!(s.post(piece(b'x', 1)).is_err(), "one at a time");
            s.send_all(piece(b'b', 10)).await.0.unwrap();
            assert!(!s.has_posted());
            s.post(piece(b'c', 3_000_000)).unwrap();
            assert_eq!(s.send_parts([b"d", b"e"]).await.unwrap(), 2);
            s.post(piece(b'f', 3_000_000)).unwrap();
            // Given up while it waits: what was posted goes all the same.
            {
                let mut given_up = std::pin::pin!(s.send_all(piece(b'x', 5)));
                assert!(std::future::poll_fn(|cx| Poll::Ready(given_up.as_mut().poll(cx).is_pending())).await);
            }
            AsyncStream::settle(&s).await;
        })
        .await;
        while !reader.is_finished() {
            rt::sleep(Duration::from_millis(2)).await;
        }
        let all = reader.join().unwrap();
        let expected = [vec![b'a'; 4_000_000], vec![b'b'; 10], vec![b'c'; 3_000_000], b"de".to_vec(), vec![b'f'; 3_000_000]].concat();
        assert!(all == expected, "{} bytes of {}", all.len(), expected.len());
    });
}

#[test]
fn who_posts_to_a_broken_connection_hears_of_it_when_receiving() {
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().await.unwrap();
        drop(client);
        let got = in_a_batch(async move {
            let _ = s.post(Buf::from_vec(vec![1; 100]));
            let first = s.recv(rt::buf_pool().get()).await.0;
            // It has gone, whatever the system says first.
            assert!(!s.has_posted());
            first
        })
        .await;
        assert!(matches!(got, Ok(0) | Err(_)), "{got:?}");
    });
}

/// Room for one byte.
fn one_byte() -> Buf {
    let mut buf = Buf::from_vec(vec![0]);
    buf.clear();
    buf
}

/// What is posted runs with the sockets that are ready, and the flow that waits for it there as well: it has
/// to go on by itself after that.
#[test]
fn a_flow_that_begins_behind_a_posted_buffer_goes_on() {
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let at = l.local_addr().unwrap();
        let mut source = std::net::TcpStream::connect(at).unwrap();
        let (from, _) = l.accept().await.unwrap();
        let mut sink = std::net::TcpStream::connect(at).unwrap();
        let (to, _) = l.accept().await.unwrap();
        sink.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // More than a buffer takes: the flow has to receive again and again.
        const LEN: usize = 200_000;
        let writer = std::thread::spawn(move || std::io::Write::write_all(&mut source, &vec![b'b'; LEN]));
        let reader = std::thread::spawn(move || {
            let mut all = Vec::new();
            sink.read_to_end(&mut all).map(|_| all)
        });
        writer.join().unwrap().unwrap();
        in_a_batch(async move {
            // (It is known that there is something to receive.)
            let (got, first) = from.recv(one_byte()).await;
            got.unwrap();
            to.post(Buf::from_vec(vec![b'a'; 1000])).expect("nothing is under way");
            let flow = Rc::new(rt::flow());
            loop {
                match from.serve(&to, &flow).await {
                    rt::Over::Much => {}
                    over => break assert_eq!(over, rt::Over::End),
                }
            }
            assert_eq!(flow.moved() as usize + first.len(), LEN);
            AsyncStream::settle(&to).await;
        })
        .await;
        while !reader.is_finished() {
            rt::sleep(Duration::from_millis(2)).await;
        }
        let all = reader.join().unwrap().expect("it goes on");
        assert_eq!((all.iter().filter(|b| **b == b'a').count(), all.len()), (1000, 1000 + LEN - 1));
    });
}
