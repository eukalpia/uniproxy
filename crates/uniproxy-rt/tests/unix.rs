//! Unix sockets: names, rights, and what is left of a listener that is gone.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_io::unix::{Access, SocketFile};
use uniproxy_rt::{self as rt, ConnectOpts, Runtime, StreamOpts, TcpListener, TcpStream};

/// A path for a socket; the file is removed in the end.
struct Path(PathBuf);

impl Path {
    fn new(name: &str) -> Path {
        let path = std::env::temp_dir().join(format!("up-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Path(path)
    }

    fn addr(&self) -> Addr {
        format!("unix:{}", self.0.display()).parse().unwrap()
    }

    fn mode(&self) -> u32 {
        std::fs::metadata(&self.0).unwrap().permissions().mode() & 0o777
    }
}

impl Drop for Path {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn both_ends_talk_and_know_where() {
    let path = Path::new("talk");
    let addr = path.addr();
    rt::block_on(async move {
        let l = TcpListener::bind_to(addr).unwrap();
        // The options are for TCP: they do not get in the way.
        let stream = StreamOpts { nolinger: true, user_timeout: Some(1), ..StreamOpts::default() };
        let tcp = ConnectOpts { stream, tfo: true, ..ConnectOpts::default() };
        let c = TcpStream::connect_with(addr, &tcp).await.unwrap();
        let (s, from) = l.accept().await.unwrap();
        assert_eq!((from, s.bound_to(), c.bound_to()), (addr, Some(addr), None));
        assert!(s.peer_addr().is_err() && c.is_quiet());
        let big = vec![7u8; 1_000_000];
        rt::spawn(async move {
            c.send_all(Buf::from_vec(big)).await.0.unwrap();
            c.shutdown_write().unwrap();
        });
        let (mut got, mut buf) = (0, rt::buf_pool().get());
        loop {
            let (r, b) = s.recv(buf).await;
            buf = b;
            match r.unwrap() {
                0 => break,
                n => got += n,
            }
            assert!(buf.as_slice().iter().all(|b| *b == 7));
            buf.clear();
        }
        assert_eq!(got, 1_000_000);
    });
}

#[test]
fn a_file_that_nobody_listens_on_is_replaced_and_any_other_is_not() {
    let path = Path::new("stale");
    let open = |opts: &ListenOpts| sock::open(path.addr(), 4, opts);
    drop(UnixListener::bind(&path.0).unwrap()); // leaves its file
    let ours = open(&ListenOpts::default()).unwrap();
    assert_eq!((ours.len(), path.mode()), (1, 0o660), "one socket, for the owner and the group");
    assert_eq!(open(&ListenOpts::default()).unwrap_err().kind(), ErrorKind::AddrInUse);
    UnixStream::connect(&path.0).unwrap();
    drop(ours);
    let access = Access { mode: 0o600, ..Access::default() };
    let _ours = open(&ListenOpts { access, ..ListenOpts::default() }).unwrap();
    assert_eq!(path.mode(), 0o600);
    std::fs::remove_file(&path.0).unwrap();
    std::fs::write(&path.0, "a file of somebody").unwrap();
    assert_eq!(open(&ListenOpts::default()).unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&path.0).unwrap(), b"a file of somebody");
}

#[test]
fn a_listener_takes_its_file_with_it_and_no_other() {
    let path = Path::new("file");
    let ours = sock::open(path.addr(), 1, &ListenOpts::default()).unwrap();
    let file = SocketFile::of(path.addr()).unwrap();
    drop((file, ours));
    assert!(!path.0.exists());
    let _ours = sock::open(path.addr(), 1, &ListenOpts::default()).unwrap();
    let file = SocketFile::of(path.addr()).unwrap();
    std::fs::rename(&path.0, path.0.with_extension("old")).unwrap();
    let _theirs = UnixListener::bind(&path.0).unwrap();
    drop(file);
    assert!(path.0.exists(), "it is the file of another listener");
    std::fs::remove_file(path.0.with_extension("old")).unwrap();
}

#[test]
fn nobody_there_is_an_error() {
    let path = Path::new("nobody");
    let addr = path.addr();
    rt::block_on(async move {
        let refused = TcpStream::connect(addr).await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NotFound);
    });
    drop(UnixListener::bind(&path.0).unwrap());
    rt::block_on(async move {
        let refused = TcpStream::connect(addr).await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
    });
}

/// A server that does not keep up refuses: the request can go to another one at once.
#[test]
fn a_full_queue_refuses() {
    let path = Path::new("full");
    let _l = sock::open(path.addr(), 1, &ListenOpts { backlog: 1, ..ListenOpts::default() }).unwrap();
    let addr = path.addr();
    rt::block_on(async move {
        let mut waiting = Vec::new();
        let refused = loop {
            match TcpStream::connect(addr).await {
                Ok(c) => waiting.push(c),
                Err(e) => break e,
            }
            assert!(waiting.len() < 100);
        };
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
    });
}

#[test]
fn every_thread_gets_connections() {
    let path = Path::new("shared");
    let rt = Runtime::new(3);
    let shared = rt.listen_with(path.addr(), &ListenOpts::default(), StreamOpts::default()).unwrap();
    assert_eq!(shared.local_addr(), path.addr());
    let served: Arc<[AtomicUsize; 3]> = Arc::default();
    let (counts, file) = (served.clone(), path.0.clone());
    std::thread::spawn(move || {
        rt.run(move |ctx| {
            let (accept, counts) = (shared.local(&ctx), counts.clone());
            async move {
                loop {
                    let (s, _) = accept.accept().await.unwrap();
                    counts[ctx.index].fetch_add(1, Ordering::SeqCst);
                    s.send_all(Buf::from_vec(b"ok".to_vec())).await.0.unwrap();
                }
            }
        })
    });
    let ask = || {
        let mut c = UnixStream::connect(&file).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(b"x").unwrap();
        let mut got = [0; 2];
        c.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ok");
    };
    let so_far = || [0, 1, 2].map(|i| served[i].load(Ordering::SeqCst));
    // (Who gets how many depends on what all threads of the process have to do, and other tests run in it.)
    let begun = std::time::Instant::now();
    while so_far().contains(&0) {
        assert!(begun.elapsed() < Duration::from_secs(10), "{:?}", so_far());
        ask();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn names_without_a_file() {
    rt::block_on(async {
        for (kind, other) in [("abns", "abnsz"), ("abnsz", "abns")] {
            let name = format!("up-{}", std::process::id());
            let addr: Addr = format!("{kind}:{name}").parse().unwrap();
            let l = TcpListener::bind_to(addr).unwrap();
            let c = TcpStream::connect(addr).await.unwrap();
            assert_eq!((l.accept().await.unwrap().1, c.bound_to()), (addr, None));
            let other: Addr = format!("{other}:{name}").parse().unwrap();
            assert!(TcpStream::connect(other).await.is_err(), "the zero bytes make it another name");
        }
    });
}

#[cfg(not(target_os = "linux"))]
#[test]
fn names_without_a_file_are_for_linux() {
    let addr: Addr = "abns:app".parse().unwrap();
    assert_eq!(TcpListener::bind_to(addr).unwrap_err().kind(), ErrorKind::Unsupported);
}

/// Threads that take nothing (a proxy that is full) leave their clients to the kernel, and the
/// process does not run out of files.
#[test]
fn connections_that_nobody_takes_are_not_collected() {
    use uniproxy_io::sock::ListenOpts;
    use uniproxy_rt::{Runtime, StreamOpts};
    let file = std::env::temp_dir().join(format!("up-{}-collect", std::process::id()));
    let addr: uniproxy_addr::Addr = format!("unix:{}", file.display()).parse().unwrap();
    let runtime = Runtime::new(1);
    let shared = runtime.listen_with(addr, &ListenOpts::default(), StreamOpts::default()).unwrap();
    std::thread::spawn(move || {
        runtime.run(move |ctx| {
            let accept = shared.local(&ctx);
            async move {
                std::future::pending::<()>().await;
                drop(accept);
            }
        })
    });
    let files = || std::fs::read_dir("/dev/fd").unwrap().count();
    let before = files();
    let clients: Vec<_> = (0..100).map(|_| std::os::unix::net::UnixStream::connect(&file).unwrap()).collect();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let accepted = files() - before - clients.len();
    // As many as wait for the thread at most (32), and what was accepted in one go with the last of them.
    assert!((1..=64).contains(&accepted), "{accepted}");
}
