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
        // The client is silent; the server streams for 600 ms or more with idle = 150 ms. The
        // number of pieces is fixed: a busy machine makes it slower, not shorter.
        const TICKS: usize = 30;
        let srv = std::thread::spawn(move || {
            for _ in 0..TICKS {
                server.write_all(b"tick").unwrap();
                std::thread::sleep(Duration::from_millis(20));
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
        let stats = pipe(&a, &b, Duration::from_millis(150), |_, _| {}).await;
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
