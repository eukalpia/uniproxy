use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use uniproxy_core::pipe::{End, Patience, pipe};
use uniproxy_rt::{self as rt, TcpListener, TcpStream};

/// Returns (runtime-side socket, std-side socket) of a fresh connection.
async fn pair() -> (TcpStream, std::net::TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr: SocketAddr = l.local_addr().unwrap();
    let std_side = std::net::TcpStream::connect(addr).unwrap();
    let (rt_side, _) = l.accept().await.unwrap();
    (rt_side, std_side)
}

const IDLE: Duration = Duration::from_secs(5);

#[test]
fn moves_data_both_ways_concurrently() {
    rt::block_on(async {
        let (a, mut client) = pair().await;
        let (b, mut server) = pair().await;
        let size = 1 << 20;
        let up: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let down: Vec<u8> = (0..size).map(|i| (i % 241) as u8).collect();
        let (u2, d2) = (up.clone(), down.clone());
        let c = std::thread::spawn(move || {
            let mut w = client.try_clone().unwrap();
            let t = std::thread::spawn(move || {
                w.write_all(&u2).unwrap();
                w.shutdown(std::net::Shutdown::Write).unwrap();
            });
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            t.join().unwrap();
            got
        });
        let s = std::thread::spawn(move || {
            let mut w = server.try_clone().unwrap();
            let t = std::thread::spawn(move || {
                w.write_all(&d2).unwrap();
                w.shutdown(std::net::Shutdown::Write).unwrap();
            });
            let mut got = Vec::new();
            server.read_to_end(&mut got).unwrap();
            t.join().unwrap();
            got
        });
        let stats = pipe(&a, &b, IDLE, |_, _| {}).await;
        assert_eq!(stats.end, End::Closed);
        assert_eq!(stats.up, size as u64);
        assert_eq!(stats.down, size as u64);
        drop((a, b));
        assert_eq!(c.join().unwrap(), down);
        assert_eq!(s.join().unwrap(), up);
    });
}

#[test]
fn half_close_delivers_full_response() {
    rt::block_on(async {
        let (a, mut client) = pair().await;
        let (b, mut server) = pair().await;
        // Backend answers only after it sees EOF from the client.
        let srv = std::thread::spawn(move || {
            let mut req = Vec::new();
            server.read_to_end(&mut req).unwrap();
            server.write_all(&[b'R'; 300_000]).unwrap();
            req
        });
        let cli = std::thread::spawn(move || {
            client.write_all(b"request").unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).unwrap();
            resp.len()
        });
        let stats = pipe(&a, &b, IDLE, |_, _| {}).await;
        drop((a, b));
        assert_eq!(stats.end, End::Closed);
        assert_eq!(srv.join().unwrap(), b"request");
        assert_eq!(cli.join().unwrap(), 300_000);
    });
}

#[test]
fn idle_connection_is_closed() {
    rt::block_on(async {
        let (a, _client) = pair().await;
        let (b, _server) = pair().await;
        let t = Instant::now();
        let stats = pipe(&a, &b, Duration::from_millis(100), |_, _| {}).await;
        assert_eq!(stats.end, End::ClientIdle);
        let e = t.elapsed();
        assert!(e >= Duration::from_millis(100) && e < Duration::from_secs(1), "{e:?}");
    });
}

#[test]
fn one_way_stream_is_not_idle() {
    rt::block_on(async {
        let (a, mut client) = pair().await;
        let (b, mut server) = pair().await;
        // The client is silent; the server streams for 1500 ms or more with idle = 600 ms. The
        // number of pieces is fixed: a busy machine makes it slower, not shorter.
        const TICKS: usize = 30;
        let srv = std::thread::spawn(move || {
            for _ in 0..TICKS {
                server.write_all(b"tick").unwrap();
                std::thread::sleep(Duration::from_millis(50));
            }
            server.shutdown(std::net::Shutdown::Write).unwrap();
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).unwrap();
        });
        let cli = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            let mut shut = false;
            loop {
                match client.read(&mut buf).unwrap() {
                    0 => break,
                    n => got.extend_from_slice(&buf[..n]),
                }
                if !shut && got.len() >= 4 * 25 {
                    client.shutdown(std::net::Shutdown::Write).unwrap();
                    shut = true;
                }
            }
            got.len()
        });
        let stats = pipe(&a, &b, Duration::from_millis(600), |_, _| {}).await;
        drop((a, b));
        assert_eq!(stats.end, End::Closed, "{stats:?}");
        srv.join().unwrap();
        assert_eq!(cli.join().unwrap(), 4 * TICKS);
    });
}

const SHORT: Duration = Duration::from_millis(150);

/// Runs a pipe to its end: how it ended, and after how long. `peers` gets the other ends.
fn ends_as(patience: Patience, peers: impl FnOnce(&mut std::net::TcpStream, &mut std::net::TcpStream)) -> (End, Duration) {
    rt::block_on(async {
        let (a, mut client) = pair().await;
        let (b, mut server) = pair().await;
        peers(&mut client, &mut server);
        let began = Instant::now();
        (pipe(&a, &b, patience, |_, _| {}).await.end, began.elapsed())
    })
}

#[test]
fn the_one_that_may_be_silent_for_less_ends_it() {
    let quiet = |_: &mut std::net::TcpStream, _: &mut std::net::TcpStream| {};
    let long = Patience::from(IDLE);
    let (end, took) = ends_as(Patience { client: SHORT, ..long }, quiet);
    assert!(end == End::ClientIdle && took >= SHORT && took < IDLE, "{end:?} {took:?}");
    let (end, took) = ends_as(Patience { server: SHORT, ..long }, quiet);
    assert!(end == End::ServerIdle && took >= SHORT && took < IDLE, "{end:?} {took:?}");
}

/// Once an end is told that it gets nothing more, it has another limit.
#[test]
fn half_closed_connections_have_limits_of_their_own() {
    let long = Patience::from(IDLE);
    let shut = |s: &mut std::net::TcpStream| s.shutdown(std::net::Shutdown::Write).unwrap();
    let after_client = |p| ends_as(p, |client, _| shut(client));
    let after_server = |p| ends_as(p, |_, server| shut(server));
    let of_server = Patience { server_fin: SHORT, ..long };
    let of_client = Patience { client_fin: SHORT, ..long };
    let (end, took) = after_client(of_server);
    assert!(end == End::ServerIdle && took >= SHORT && took < IDLE, "{end:?} {took:?}");
    let (end, took) = after_server(of_client);
    assert!(end == End::ClientIdle && took >= SHORT && took < IDLE, "{end:?} {took:?}");
    // The other way round it is the usual limit.
    let short = Patience { client: SHORT * 2, server: SHORT * 2, ..long };
    let (end, took) = after_client(Patience { client_fin: SHORT, ..short });
    assert!(end == End::ServerIdle && took >= SHORT && took < IDLE + SHORT, "{end:?} {took:?}");
}

/// A client that does not read for longer than the server may be silent: the server is not to
/// blame, as nothing is read from it meanwhile.
#[test]
fn a_server_that_is_not_read_from_is_not_silent() {
    let patience = Patience { client: IDLE, server: SHORT, ..Patience::from(IDLE) };
    const SIZE: usize = 32 << 20;
    let (send, got) = std::sync::mpsc::channel();
    let (end, _) = ends_as(patience, |client, server| {
        let (mut client, mut server) = (client.try_clone().unwrap(), server.try_clone().unwrap());
        std::thread::spawn(move || {
            server.write_all(&vec![7; SIZE]).unwrap();
            server.shutdown(std::net::Shutdown::Write).unwrap();
        });
        std::thread::spawn(move || {
            std::thread::sleep(SHORT * 4);
            let mut all = Vec::new();
            client.read_to_end(&mut all).unwrap();
            send.send(all.len()).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
        });
    });
    assert_eq!((end, got.recv().unwrap()), (End::Closed, SIZE));
}

/// `option independent-streams`: one end talks on, and the silence of the other one ends the tunnel all the
/// same, if that is said of it.
#[test]
fn what_goes_to_an_end_is_no_word_of_it_where_that_is_said() {
    let short = Duration::from_millis(300);
    let of = |client_alone, server_alone| Patience { client_alone, server_alone, client: if client_alone { short } else { IDLE }, server: if server_alone { short } else { IDLE }, ..IDLE.into() };
    let talks = |s: &mut std::net::TcpStream, times: u32| {
        let mut s = s.try_clone().unwrap();
        std::thread::spawn(move || {
            for _ in 0..times {
                if s.write_all(b"anybody there?").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
    };
    for (patience, by_client, end) in [(of(false, true), true, End::ServerIdle), (of(true, false), false, End::ClientIdle)] {
        let (ended, took) = ends_as(patience, |client, server| talks(if by_client { client } else { server }, 60));
        assert_eq!(ended, end);
        assert!(took >= short && took < IDLE, "{took:?}");
    }
    // The one that talks is not silent, and neither is one of whom it is not said.
    for (patience, by_client) in [(of(true, false), true), (Patience::from(short), true), (Patience::from(short), false)] {
        let (_, took) = ends_as(patience, |client, server| talks(if by_client { client } else { server }, 45));
        assert!(took >= Duration::from_millis(45 * 20), "{took:?}");
    }
}

#[test]
fn it_is_known_who_broke_off() {
    rt::block_on(async {
        let (a, client) = pair().await;
        let (b, _server) = pair().await;
        set_linger_zero(&client); // close() now sends RST instead of FIN
        drop(client);
        std::thread::sleep(Duration::from_millis(20));
        let stats = pipe(&a, &b, IDLE, |_, _| {}).await;
        assert_eq!(stats.end, End::ClientLost, "{stats:?}");
    });
}

fn set_linger_zero(s: &std::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let l = libc::linger { l_onoff: 1, l_linger: 0 };
    // SAFETY: valid fd and a correctly sized linger struct.
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &l as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0);
}

/// Exchanges `n` messages over a tunnel, one after the other.
fn chat(client: &mut std::net::TcpStream, server: &mut std::net::TcpStream, n: usize) {
    let mut b = [0u8; 4];
    for _ in 0..n {
        client.write_all(b"ping").unwrap();
        server.read_exact(&mut b).unwrap();
        server.write_all(b"pong").unwrap();
        client.read_exact(&mut b).unwrap();
    }
}

#[test]
fn a_silent_tunnel_holds_no_buffers_and_nobody_is_woken_for_every_message() {
    use std::cell::Cell;
    rt::block_on(async {
        let free = rt::buf_pool().handed_out();
        let (a, mut client) = pair().await;
        let (b, mut server) = pair().await;
        let (told, up) = (Cell::new(0), Cell::new(0));
        let count = |way, n| {
            told.set(told.get() + 1);
            if way == uniproxy_core::pace::Way::Up {
                up.set(up.get() + n);
            }
        };
        let mut tunnel = std::pin::pin!(pipe(&a, &b, IDLE, count));
        let talk = std::thread::spawn(move || {
            chat(&mut client, &mut server, 1000);
            (client, server)
        });
        while !talk.is_finished() {
            assert!(rt::timeout(Duration::from_millis(2), &mut tunnel).await.is_err(), "it goes on");
        }
        let peers = talk.join().unwrap();
        assert!(rt::timeout(Duration::from_millis(1200), &mut tunnel).await.is_err());
        assert_eq!(up.get(), 4000, "all are counted while the tunnel stands");
        assert!(told.get() < 1000, "{} times", told.get());
        assert_eq!(rt::buf_pool().handed_out(), free);
        // The first message after a silence is told of at once.
        let before = told.get();
        let talk = std::thread::spawn(move || {
            let (mut client, mut server) = peers;
            chat(&mut client, &mut server, 1);
            (client, server)
        });
        assert!(rt::timeout(Duration::from_millis(300), &mut tunnel).await.is_err());
        assert!(told.get() > before);
        drop(talk.join().unwrap());
        assert_eq!(tunnel.await.end, End::Closed);
    });
}

#[test]
fn a_tunnel_that_is_broken_off_here_ends_at_once() {
    rt::block_on(async {
        let (a, mut client) = pair().await;
        let (b, mut server) = pair().await;
        let handle = a.handle();
        rt::spawn(async move {
            rt::sleep(SHORT).await;
            handle.part(rt::Parting::Reset);
        });
        let talk = std::thread::spawn(move || {
            chat(&mut client, &mut server, 3);
            std::thread::sleep(IDLE);
        });
        let began = Instant::now();
        let stats = pipe(&a, &b, IDLE * 2, |_, _| {}).await;
        assert_eq!((stats.end, stats.up, stats.down), (End::ClientLost, 12, 12));
        assert!(began.elapsed() < IDLE);
        drop(talk);
    });
}

#[test]
fn what_is_given_up_in_the_middle_is_counted_and_leaves_nothing_behind() {
    use std::cell::Cell;
    rt::block_on(async {
        let free = rt::buf_pool().handed_out();
        let (a, client) = pair().await;
        let (b, server) = pair().await;
        let sum = Cell::new(0);
        // Nobody reads at the other end, so that something is always on its way.
        let mut writer = client.try_clone().unwrap();
        let writes = std::thread::spawn(move || {
            let mut sent = 0;
            while let Ok(n) = writer.write(&[1; 50_000]) {
                sent += n;
            }
            sent
        });
        assert!(rt::timeout(SHORT, pipe(&a, &b, IDLE, |_, n| sum.set(sum.get() + n))).await.is_err());
        assert!(sum.get() > 0);
        assert_eq!(rt::buf_pool().handed_out(), free);
        drop((a, b, server));
        assert!(writes.join().unwrap() as u64 >= sum.get());
        drop(client);
    });
}

/// Numbers that look like chance and are the same in every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (self.0 >> 33) % n
    }

    /// Few bytes mostly, many now and then.
    fn size(&mut self) -> usize {
        let most = [100, 3_000, 30_000, 300_000][self.below(4) as usize];
        1 + self.below(most) as usize
    }
}

/// The byte at `i` of what the side `seed` says.
fn said(seed: u64, i: usize) -> u8 {
    (seed.wrapping_mul(31).wrapping_add(i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
}

/// Says `len` bytes in pieces of all sizes, with pauses, and ends its side. Checks what the other one
/// says meanwhile; returns how much that was.
fn converse(s: std::net::TcpStream, seed: u64, len: usize, other: u64) -> usize {
    let mut w = s.try_clone().unwrap();
    let writer = std::thread::spawn(move || {
        let (mut dice, mut at) = (Dice(seed), 0);
        while at < len {
            let n = dice.size().min(len - at);
            let piece: Vec<u8> = (at..at + n).map(|i| said(seed, i)).collect();
            w.write_all(&piece).unwrap();
            at += n;
            if dice.below(8) == 0 {
                std::thread::sleep(Duration::from_micros(dice.below(3000)));
            }
        }
        w.shutdown(std::net::Shutdown::Write).unwrap();
    });
    let (mut s, mut dice, mut at) = (s, Dice(seed ^ 0xffff), 0);
    let mut buf = vec![0; 300_000];
    loop {
        let most = dice.size();
        let n = s.read(&mut buf[..most]).unwrap();
        if n == 0 {
            break;
        }
        let wrong = buf[..n].iter().enumerate().position(|(i, b)| *b != said(other, at + i));
        assert_eq!(wrong, None, "after {at} bytes of {other}");
        at += n;
        if dice.below(8) == 0 {
            std::thread::sleep(Duration::from_micros(dice.below(3000)));
        }
    }
    writer.join().unwrap();
    at
}

#[test]
fn many_tunnels_at_once_mix_nothing_and_lose_nothing() {
    use std::cell::RefCell;
    use std::rc::Rc;
    const TUNNELS: u64 = 100;
    rt::block_on(async {
        let ended = Rc::new(RefCell::new(Vec::new()));
        let mut peers = Vec::new();
        for i in 0..TUNNELS {
            let (a, client) = pair().await;
            let (b, server) = pair().await;
            let (up, down) = (i * 2 + 1, i * 2 + 2);
            let mut dice = Dice(i + 7);
            let (long, short) = (dice.size() * 20, dice.size());
            let (of_client, of_server) = if i % 2 == 0 { (long, short) } else { (short, long) };
            peers.push(std::thread::spawn(move || {
                let far = std::thread::spawn(move || converse(server, down, of_server, up));
                (converse(client, up, of_client, down), far.join().unwrap()) == (of_server, of_client)
            }));
            let ended = ended.clone();
            rt::spawn(async move {
                let stats = pipe(&a, &b, IDLE * 4, |_, _| {}).await;
                ended.borrow_mut().push((stats.end, stats.up == of_client as u64, stats.down == of_server as u64));
            });
        }
        while ended.borrow().len() < TUNNELS as usize {
            rt::sleep(Duration::from_millis(5)).await;
        }
        assert!(ended.borrow().iter().all(|e| *e == (End::Closed, true, true)), "{:?}", ended.borrow());
        assert!(peers.into_iter().all(|p| p.join().unwrap()));
        assert_eq!(rt::buf_pool().handed_out(), 0);
    });
}
