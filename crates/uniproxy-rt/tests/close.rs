//! A listener that is closed while the process goes on.

use std::io::ErrorKind;
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_io::sock::ListenOpts;
use uniproxy_rt::{Runtime, StreamOpts};

#[test]
fn a_closed_listener_ends_its_loops_on_every_thread() {
    let file = std::env::temp_dir().join(format!("up-{}-close", std::process::id()));
    let unix: Addr = format!("unix:{}", file.display()).parse().unwrap();
    for addr in ["127.0.0.1:0".parse().unwrap(), unix] {
        let rt = Runtime::new(3);
        let shared = rt.listen_with(addr, &ListenOpts::default(), StreamOpts::default()).unwrap();
        let (addr, close) = (shared.local_addr(), shared.close_handle());
        let connect = || match addr {
            Addr::Ip(addr) => TcpStream::connect(addr).map(OwnedFd::from),
            Addr::Unix(_) => UnixStream::connect(&file).map(OwnedFd::from),
        };
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let threads = std::thread::spawn(move || {
            rt.run(move |ctx| {
                let (accept, count) = (shared.local(&ctx), count.clone());
                async move {
                    while accept.accept_until_shutdown().await.is_some() {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        });
        let since = Instant::now();
        for n in 1..=5 {
            let _client = connect().unwrap(); // the Mac accepts nobody who has gone
            while accepted.load(Ordering::SeqCst) < n {
                assert!(since.elapsed() < Duration::from_secs(20), "{addr}: {n}");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        close.close();
        threads.join().unwrap().unwrap(); // or it never ends
        let refused = connect().unwrap_err().kind();
        assert!(matches!(refused, ErrorKind::ConnectionRefused | ErrorKind::NotFound), "{addr}: {refused}");
    }
}
