//! Separate test binary: a thread gets connections by how many of them it has in the whole process, other tests' as well.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use uniproxy_buf::{Buf, BufPool};
use uniproxy_io::sock::ListenOpts;
use uniproxy_rt::{Runtime, StreamOpts};

#[test]
fn every_thread_gets_connections_of_a_unix_socket() {
    let file = std::env::temp_dir().join(format!("up-{}-deal", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let rt = Runtime::new(3);
    let addr = format!("unix:{}", file.display()).parse().unwrap();
    let shared = rt.listen_with(addr, &ListenOpts::default(), StreamOpts::default()).unwrap();
    assert_eq!(shared.local_addr(), addr);
    let served: Arc<[AtomicUsize; 3]> = Arc::default();
    let counts = served.clone();
    std::thread::spawn(move || {
        rt.run(move |ctx| {
            let (accept, counts) = (shared.local(&ctx), counts.clone());
            async move {
                loop {
                    let (s, _) = accept.accept().await.unwrap();
                    // (A connection that is closed with something unread is broken off for the client.)
                    assert_eq!(s.recv(BufPool::new(16, 1).get()).await.0.unwrap(), 1);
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
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"ok");
    };
    let so_far = || [0, 1, 2].map(|i| served[i].load(Ordering::SeqCst));
    // (They do not all begin at once.)
    let begun = Instant::now();
    while so_far().contains(&0) {
        assert!(begun.elapsed() < Duration::from_secs(10), "{:?}", so_far());
        ask();
    }
    let before = so_far();
    (0..9).for_each(|_| ask());
    let after = so_far();
    assert_eq!([0, 1, 2].map(|i| after[i] - before[i]), [3, 3, 3]);
    let _ = std::fs::remove_file(&file);
}
