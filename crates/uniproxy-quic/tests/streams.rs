//! Streams, their ends and their windows, on one thread.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_quic::{Bytes, Congestion, Event, Lost, NotWanted, Read, Settings};
use uniproxy_rt as rt;

use crate::support::{NAME, PROTOCOL, Pair, ask, echo, everybody, lost, some_bytes, until, until_with};

fn pair() -> Pair {
    Pair::new(Settings::default(), Settings::default(), everybody)
}

#[test]
fn what_is_sent_comes_back() {
    rt::block_on(async {
        let pair = pair();
        let (client, server) = pair.connect().await;
        assert_eq!(server.server_name().as_deref(), Some(NAME));
        assert_eq!(server.protocol().as_deref(), Some(PROTOCOL));
        assert_eq!(server.peer_cert(), None);
        assert!(client.peer_cert().is_some());
        assert_eq!(client.peer_addr(), pair.addr);
        rt::spawn(async { drop(echo(server).await) });
        for len in [0, 1, 1200, 70_000, 5_000_000] {
            let message = some_bytes(len);
            assert!(ask(&client, message.clone()).await == message, "{len} bytes");
        }
    });
}

#[test]
fn every_congestion_control_and_single_datagrams_work() {
    for congestion in [Congestion::Cubic, Congestion::NewReno, Congestion::Bbr] {
        rt::block_on(async move {
            let settings = Settings { congestion, segmentation: false, ..Settings::default() };
            let (client, server) = Pair::new(settings.clone(), settings, everybody).connect().await;
            rt::spawn(async { drop(echo(server).await) });
            let message = some_bytes(500_000);
            assert!(ask(&client, message.clone()).await == message, "{congestion:?}");
        });
    }
}

#[test]
fn a_peer_opens_no_more_streams_than_it_may() {
    rt::block_on(async {
        let settings = Settings { streams: 3, ..Settings::default() };
        let (client, server) = Pair::new(settings, Settings::default(), everybody).connect().await;
        let ids: Vec<_> = (0..3).map(|_| client.open(true).unwrap()).collect();
        assert_eq!(client.open(true), None);
        rt::spawn(async { drop(echo(server).await) });
        client.finish(ids[0]).unwrap();
        // The stream is over when both of its ways are, and then another may be opened.
        until(&client, |e| (e == Event::Readable(ids[0])).then_some(())).await;
        assert_eq!(client.read(ids[0], 1, &mut Vec::new()), Read::End);
        until(&client, |e| (e == Event::MayOpen).then_some(())).await;
        assert!(client.open(true).is_some());
    });
}

#[test]
fn a_peer_that_is_not_read_sends_no_more_than_its_windows() {
    rt::block_on(async {
        let (stream_window, window) = (100_000, 250_000);
        let settings = Settings { stream_window, window, ..Settings::default() };
        let (client, server) = Pair::new(settings, Settings::default(), everybody).connect().await;
        let ids: Vec<_> = (0..4).map(|_| client.open(true).unwrap()).collect();
        let mut taken = Vec::new();
        for id in &ids {
            taken.push(client.write(*id, &mut [Bytes::from(vec![7; 1_000_000])]).unwrap());
        }
        assert_eq!(taken, [100_000, 100_000, 50_000, 0]);
        until_with(&server, &client, |e| (e == Event::Opened(ids[0])).then_some(())).await;
        // What is read is given back.
        let mut read = 0;
        while read < 100_000 {
            let mut pieces = Vec::new();
            let next = server.read(ids[0], 30_000, &mut pieces);
            let now = pieces.iter().map(Bytes::len).sum::<usize>();
            read += now;
            match next {
                Read::More => assert_eq!(now, 30_000),
                Read::Nothing if read == 100_000 => {}
                Read::Nothing => until_with(&server, &client, |e| (e == Event::Readable(ids[0])).then_some(())).await,
                other => panic!("{other:?}"),
            }
        }
        until_with(&client, &server, |e| (e == Event::Writable(ids[0])).then_some(())).await;
        assert!(client.write(ids[0], &mut [Bytes::from(vec![7; 1_000_000])]).unwrap() > 0);
    });
}

/// Many streams want more than the connection takes at once, and one of them is always the one
/// that gets only a part of what it writes.
#[test]
fn every_stream_hears_when_it_may_go_on() {
    rt::block_on(async {
        let small = Settings { window: 200_000, stream_window: 150_000, send_window: 70_000, ..Settings::default() };
        let (client, server) = Pair::new(small.clone(), small, everybody).connect().await;
        rt::spawn(async { drop(echo(server).await) });
        let message = some_bytes(90_001);
        let mut left: Vec<_> = (0..40).map(|_| (client.open(true).unwrap(), [Bytes::from(message.clone())], Vec::new())).collect();
        for (id, rest, _) in &mut left {
            client.write(*id, rest).unwrap();
        }
        while !left.is_empty() {
            let event = until(&client, Some).await;
            let (Event::Writable(id) | Event::Readable(id)) = event else { continue };
            let Some(i) = left.iter().position(|s| s.0 == id) else { continue };
            let (_, rest, got) = &mut left[i];
            // Only what is told about is touched.
            if event == Event::Writable(id) {
                client.write_copy(id, &rest[0].clone()).map(|n| drop(rest[0].split_to(n))).unwrap();
            }
            if rest[0].is_empty() {
                let _ = client.finish(id);
            }
            let mut pieces = Vec::new();
            let next = client.read(id, usize::MAX, &mut pieces);
            got.extend(pieces.into_iter().flatten());
            if next == Read::End {
                assert!(*got == message);
                left.swap_remove(i);
            }
        }
    });
}

#[test]
fn what_is_not_acknowledged_is_bounded() {
    rt::block_on(async {
        let settings = Settings { send_window: 60_000, ..Settings::default() };
        let (client, _server) = Pair::new(Settings::default(), settings, everybody).connect().await;
        let id = client.open(true).unwrap();
        let taken = client.write(id, &mut [Bytes::from(vec![7; 1_000_000])]).unwrap();
        assert_eq!(taken, 60_000);
    });
}

#[test]
fn codes_reach_the_other_side() {
    rt::block_on(async {
        let (client, server) = pair().connect().await;
        let (given_up, stopped) = (client.open(true).unwrap(), client.open(false).unwrap());
        client.write(given_up, &mut [Bytes::from_static(b"begun")]).unwrap();
        client.write(stopped, &mut [Bytes::from_static(b"begun")]).unwrap();
        client.reset(given_up, 0x10c);
        let client = Rc::new(client);
        let task = client.clone();
        let heard = Rc::new(Cell::new(None));
        let hears = heard.clone();
        rt::spawn(async move {
            hears.set(Some(until(&task, |e| if let Event::Stopped { stream, code } = e { Some((stream, code)) } else { None }).await));
            drop(until(&task, lost).await);
        });
        let id = until(&server, |e| if let Event::Opened(id) = e { (id == given_up).then_some(id) } else { None }).await;
        let read = loop {
            match server.read(id, usize::MAX, &mut Vec::new()) {
                Read::Nothing => server.changed().await,
                other => break other,
            }
        };
        assert_eq!(read, Read::Reset(0x10c));
        assert_eq!(server.read(id, 1, &mut Vec::new()), Read::Unknown);
        server.stop(stopped, 0x103);
        while heard.get().is_none() {
            let _ = rt::timeout(Duration::from_millis(20), server.changed()).await;
        }
        assert_eq!(heard.get(), Some((stopped, 0x103)));
        assert_eq!(client.write(stopped, &mut [Bytes::from_static(b"more")]), Err(NotWanted));
        // Numbers that name nothing.
        assert_eq!(server.read(u64::MAX, 1, &mut Vec::new()), Read::Unknown);
        assert_eq!(server.write(4000, &mut [Bytes::from_static(b"?")]), Err(NotWanted));
        server.reset(4000, 0);
        server.stop(4000, 0);
    });
}

/// The library says that a stream was stopped before it says that there is one.
#[test]
fn nothing_is_told_of_a_stream_before_it_is_opened() {
    rt::block_on(async {
        let (client, server) = pair().connect().await;
        let [whole, silent, reset] = [0; 3].map(|_| client.open(true).unwrap());
        client.write(whole, &mut [Bytes::from_static(b"all of it")]).unwrap();
        client.finish(whole).unwrap();
        client.reset(reset, 1);
        for id in [whole, silent, reset] {
            client.stop(id, 0x10c);
        }
        let seen = std::cell::RefCell::new(Vec::new());
        until_with(&server, &client, |e| {
            seen.borrow_mut().push(e);
            (seen.borrow().iter().filter(|e| matches!(e, Event::Stopped { .. })).count() == 3).then_some(())
        })
        .await;
        for id in [whole, silent, reset] {
            let of_it: Vec<_> = seen
                .borrow()
                .iter()
                .filter(|e| matches!(e, Event::Opened(n) | Event::Readable(n) | Event::Stopped { stream: n, .. } if *n == id))
                .cloned()
                .collect();
            assert_eq!(of_it, [Event::Opened(id), Event::Stopped { stream: id, code: 0x10c }]);
        }
        let mut got = Vec::new();
        assert_eq!(server.read(whole, 100, &mut got), Read::End);
        assert_eq!(got, ["all of it"]);
        assert_eq!(server.read(silent, 100, &mut got), Read::Nothing);
        assert_eq!(server.read(reset, 100, &mut got), Read::Reset(1));
    });
}

#[test]
fn the_end_of_a_connection_has_a_code() {
    rt::block_on(async {
        let pair = pair();
        let (client, server) = pair.connect().await;
        server.close(0x100, "done");
        assert_eq!(until(&server, lost).await, Lost::ByUs);
        assert_eq!(until(&client, lost).await, Lost::Closed(0x100));
        let (client, server) = pair.connect().await;
        drop(server);
        assert_eq!(until(&client, lost).await, Lost::Closed(0));
    });
}
