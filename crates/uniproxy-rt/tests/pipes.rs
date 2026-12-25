//! Bytes that go from socket to socket through a pipe, without a copy.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;

use uniproxy_rt::{self as rt, TcpListener};

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

#[test]
fn everything_arrives_as_it_was_sent_however_it_comes() {
    const LEN: usize = 3_000_000;
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let at = l.local_addr().unwrap();
        let writer = std::thread::spawn(move || {
            let mut s = StdStream::connect(at).unwrap();
            let all = pattern(LEN);
            let (mut sent, mut size) = (0, 1);
            while sent < LEN {
                let n = size.min(LEN - sent);
                s.write_all(&all[sent..sent + n]).unwrap();
                (sent, size) = (sent + n, size * 3 % 100_003);
            }
        });
        let (from, _) = l.accept().await.unwrap();
        let reader = std::thread::spawn(move || {
            let mut all = Vec::new();
            StdStream::connect(at).unwrap().read_to_end(&mut all).unwrap();
            all
        });
        let (to, _) = l.accept().await.unwrap();
        let mut pipe = rt::pipe().expect("this system has them");
        let mut moved = 0;
        loop {
            let n = from.fill(&mut pipe, 100_000).await.unwrap();
            assert_eq!(pipe.holds(), n);
            if n == 0 {
                break;
            }
            moved += n;
            while pipe.holds() > 0 {
                assert!(to.drain(&mut pipe).await.unwrap() > 0);
            }
        }
        assert_eq!(moved, LEN);
        drop(to);
        writer.join().unwrap();
        while !reader.is_finished() {
            rt::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert!(reader.join().unwrap() == pattern(LEN));
    });
}

#[test]
fn a_pipe_comes_back_when_it_is_empty_and_goes_away_when_it_is_not() {
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut client = StdStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().await.unwrap();
        client.write_all(b"left behind").unwrap();
        let mut pipe = rt::pipe().unwrap();
        assert_eq!(s.fill(&mut pipe, 100).await.unwrap(), 11);
        assert!(s.fill(&mut pipe, 100).await.is_err(), "it is not empty");
        drop(pipe);
        client.write_all(b"next").unwrap();
        let mut pipe = rt::pipe().unwrap();
        assert_eq!(pipe.holds(), 0);
        assert_eq!(s.fill(&mut pipe, 100).await.unwrap(), 4, "nothing of what the other one held");
        // Each has two open files, so there is an end to them.
        let mut all = vec![pipe];
        while let Some(more) = rt::pipe() {
            all.push(more);
            assert!(all.len() < 10_000);
        }
        all.pop();
        assert!(rt::pipe().is_some());
    });
}
