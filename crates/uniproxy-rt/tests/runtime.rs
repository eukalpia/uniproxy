use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use uniproxy_rt::{self as rt, Runtime};

#[test]
fn every_thread_runs_with_its_index() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    Runtime::new(4)
        .run(move |ctx| {
            let s = s.clone();
            async move {
                assert_eq!(ctx.threads, 4);
                s.lock().unwrap().push(ctx.index);
            }
        })
        .unwrap();
    let mut v = seen.lock().unwrap().clone();
    v.sort();
    assert_eq!(v, [0, 1, 2, 3]);
}

#[test]
fn channel_delivers_across_threads_and_wakes_receiver() {
    let (tx, rx) = rt::channel::<u64>();
    let rx = Mutex::new(Some(rx));
    let tx = Mutex::new(Some(tx));
    let sum = Arc::new(AtomicUsize::new(0));
    let s = sum.clone();
    let shared = Arc::new((rx, tx));
    Runtime::new(2)
        .run(move |ctx| {
            let shared = shared.clone();
            let s = s.clone();
            async move {
                if ctx.index == 0 {
                    let tx = shared.1.lock().unwrap().take().unwrap();
                    for i in 1..=1000u64 {
                        tx.send(i);
                        if i % 100 == 0 {
                            rt::sleep(Duration::from_millis(1)).await;
                        }
                    }
                } else {
                    let rx = shared.0.lock().unwrap().take().unwrap();
                    while let Some(v) = rx.recv().await {
                        s.fetch_add(v as usize, Ordering::Relaxed);
                    }
                }
            }
        })
        .unwrap();
    assert_eq!(sum.load(Ordering::Relaxed), 500_500);
}

#[test]
fn channel_recv_returns_none_after_senders_dropped() {
    rt::block_on(async {
        let (tx, rx) = rt::channel::<u8>();
        let tx2 = tx.clone();
        tx.send(1);
        drop(tx);
        drop(tx2);
        assert_eq!(rx.recv().await, Some(1));
        assert_eq!(rx.recv().await, None);
    });
}

fn echo_on_all_threads(threads: usize, clients: usize) -> Vec<usize> {
    let rt = Runtime::new(threads);
    let shared = rt.listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = shared.local_addr().inet().unwrap();
    let per_thread: Arc<Vec<AtomicUsize>> = Arc::new((0..threads).map(|_| AtomicUsize::new(0)).collect());
    let served = Arc::new(AtomicUsize::new(0));

    let client = std::thread::spawn(move || {
        // In waves below the kernel's accept queue: macOS caps it at `kern.ipc.somaxconn`
        // (128) whatever `listen(2)` asked for, and resets the connections beyond it.
        const WAVE: usize = 100;
        let one = move |i: usize| {
                std::thread::spawn(move || {
                    let mut c = std::net::TcpStream::connect(addr).unwrap();
                    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let msg = format!("client-{i}");
                    c.write_all(msg.as_bytes()).unwrap();
                    let mut got = vec![0u8; msg.len()];
                    c.read_exact(&mut got).unwrap();
                    assert_eq!(got, msg.as_bytes());
                })
        };
        for from in (0..clients).step_by(WAVE) {
            let wave: Vec<_> = (from..clients.min(from + WAVE)).map(one).collect();
            for h in wave {
                h.join().unwrap();
            }
        }
    });
    let client = Arc::new(client);

    let pt = per_thread.clone();
    let sv = served.clone();
    let watch = client.clone();
    rt.run(move |ctx| {
        let shared = shared.clone();
        let pt = pt.clone();
        let sv = sv.clone();
        let client = watch.clone();
        async move {
            let acc = shared.local(&ctx);
            // A failed client ends its thread: stop then too, and let the join report it.
            while sv.load(Ordering::Acquire) < clients && !client.is_finished() {
                let Ok(Ok((s, _))) = rt::timeout(Duration::from_millis(50), acc.accept()).await else {
                    continue;
                };
                pt[ctx.index].fetch_add(1, Ordering::Relaxed);
                let sv = sv.clone();
                rt::spawn(async move {
                    let (r, b) = s.recv(rt::buf_pool().get()).await;
                    r.unwrap();
                    let (r, _) = s.send_all(b).await;
                    r.unwrap();
                    sv.fetch_add(1, Ordering::AcqRel);
                });
            }
        }
    })
    .unwrap();
    Arc::into_inner(client).expect("the runtime has stopped").join().unwrap();
    per_thread.iter().map(|c| c.load(Ordering::Relaxed)).collect()
}

#[test]
fn shared_listener_serves_all_connections() {
    let counts = echo_on_all_threads(4, 400);
    assert_eq!(counts.iter().sum::<usize>(), 400);
}

#[test]
fn connections_spread_over_threads() {
    let counts = echo_on_all_threads(4, 400);
    assert!(counts.iter().all(|&c| c >= 1), "{counts:?}");
}

#[test]
fn panic_in_thread_propagates() {
    let r = std::panic::catch_unwind(|| {
        Runtime::new(2)
            .run(|ctx| async move {
                if ctx.index == 1 {
                    panic!("boom");
                }
            })
            .unwrap();
    });
    assert!(r.is_err());
}

/// A task that is woken several times before it runs again must not take the turns of others.
#[test]
fn a_task_woken_twice_runs_once() {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::task::Poll;

    async fn run(wakes: usize, turns: Rc<Cell<u32>>) {
        std::future::poll_fn(|cx| {
            turns.set(turns.get() + 1);
            for _ in 0..wakes {
                cx.waker().wake_by_ref();
            }
            Poll::<()>::Pending
        })
        .await
    }

    let (greedy, modest) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
    let (g, m) = (greedy.clone(), modest.clone());
    rt::block_on(async move {
        rt::spawn(run(2, g));
        rt::spawn(run(1, m));
        rt::sleep(Duration::from_millis(20)).await;
    });
    let (greedy, modest) = (greedy.get(), modest.get());
    assert!(modest > 100 && greedy.abs_diff(modest) <= 1, "{greedy} and {modest} turns");
}

#[test]
fn large_buffers_are_limited_and_come_back() {
    rt::block_on(async {
        let mut held = Vec::new();
        while let Some(b) = rt::large_buf() {
            assert_eq!(b.capacity(), rt::LARGE_BUF_SIZE);
            held.push(b);
            assert!(held.len() <= 1024, "no limit");
        }
        assert!(!held.is_empty());
        held.pop();
        assert!(rt::large_buf().is_some(), "one came back");
        held.clear();
        assert!(rt::large_buf().is_some());
    });
}

/// Others may take a sender of their own, or give it back, while somebody sends.
#[test]
fn nothing_is_lost_while_senders_come_and_go() {
    const EACH: usize = 100_000;
    let (tx, rx) = rt::channel::<usize>();
    let going = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let restless: Vec<_> = (0..2)
        .map(|_| {
            let (tx, going) = (tx.clone(), going.clone());
            std::thread::spawn(move || {
                while going.load(std::sync::atomic::Ordering::Relaxed) {
                    let other = tx.clone();
                    assert!(other.is_wanted(), "the receiver is there all the time");
                }
            })
        })
        .collect();
    let senders: Vec<_> = (0..2)
        .map(|_| {
            let tx = tx.clone();
            std::thread::spawn(move || (0..EACH).for_each(|n| tx.send(n)))
        })
        .collect();
    senders.into_iter().for_each(|t| t.join().unwrap());
    going.store(false, std::sync::atomic::Ordering::Relaxed);
    let calm = restless.into_iter().map(std::thread::JoinHandle::join).filter(Result::is_ok).count();
    drop(tx);
    let got = rt::block_on(async {
        let mut got = 0;
        while rx.recv().await.is_some() {
            got += 1;
        }
        got
    });
    assert_eq!((got, calm), (2 * EACH, 2));
}

#[test]
fn a_receiver_that_goes_takes_what_it_was_sent_with_it() {
    let (tx, rx) = rt::channel::<rt::Sender<u8>>();
    let (inner, answer) = rt::channel();
    tx.send(inner);
    assert!(tx.is_wanted());
    drop(rx);
    assert!(!tx.is_wanted());
    // Whoever waits for an answer to it hears that there will be none, although `tx` is still there.
    assert_eq!(rt::block_on(answer.recv()), None);
    tx.send(rt::channel().0);
}
