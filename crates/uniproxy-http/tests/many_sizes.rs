//! Many clients at once with bodies of all sizes, in both directions, one request after the other and
//! several at a time: whatever way a body takes through the proxy, each byte arrives where it belongs.

use crate::support;

use std::io::Write;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// The byte at `i` of the body that `seed` names.
fn of(seed: usize, i: usize) -> u8 {
    ((seed.wrapping_mul(31).wrapping_add(i) as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
}

fn body(seed: usize, len: usize) -> Vec<u8> {
    (0..len).map(|i| of(seed, i)).collect()
}

struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (self.0 >> 33) as usize % n
    }

    /// Of every class that is treated differently: with the head, in an ordinary buffer, in a large one,
    /// through a pipe.
    fn size(&mut self) -> usize {
        let most = [2, 2_000, 17_000, 21_000, 60_000, 400_000][self.below(6)];
        self.below(most)
    }
}

fn chunked(data: &[u8], dice: &mut Dice) -> Vec<u8> {
    let (mut out, mut at) = (Vec::new(), 0);
    while at < data.len() {
        let n = (1 + dice.size()).min(data.len() - at);
        out.extend_from_slice(format!("{n:x}\r\n").as_bytes());
        out.extend_from_slice(&data[at..at + n]);
        out.extend_from_slice(b"\r\n");
        at += n;
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// Answers `/<seed>/<length>/<how>` with the body of that name; the length of what it got is in a field.
fn origin(s: &Seen) -> Vec<u8> {
    let path = s.head.split(' ').nth(1).unwrap();
    let parts: Vec<usize> = path.split('/').skip(1).map(|p| p.parse().unwrap()).collect();
    let [seed, len, how] = parts[..] else { panic!("{path}") };
    let whole = s.body.iter().enumerate().all(|(i, b)| *b == of(seed + 1, i));
    let body = body(seed, len);
    let head = format!("HTTP/1.1 200 OK\r\nx-got: {} {whole}\r\n", s.body.len());
    match how {
        0 => [head.as_bytes(), format!("content-length: {len}\r\n\r\n").as_bytes(), &body].concat(),
        1 => [head.as_bytes(), b"transfer-encoding: chunked\r\n\r\n", &chunked(&body, &mut Dice(seed as u64))].concat(),
        _ => [head.as_bytes(), b"connection: close\r\n\r\n", &body].concat(),
    }
}

fn clients(front: std::net::SocketAddr, n: usize, requests: usize) {
    let all: Vec<_> = (0..n)
        .map(|c| {
            std::thread::spawn(move || {
                let mut dice = Dice(c as u64 + 1);
                let (mut s, mut pending) = (connect(front), Vec::new());
                let mut left = requests;
                while left > 0 {
                    // Some are sent together.
                    let together = (1 + dice.below(4)).min(left);
                    left -= together;
                    let mut expected = Vec::new();
                    let mut bytes = Vec::new();
                    for i in 0..together {
                        let (seed, len, up) = (c * 1000 + left + i, dice.size(), if dice.below(2) == 0 { 0 } else { dice.size() });
                        let how = [0, 0, 1, 2][dice.below(4)];
                        bytes.extend_from_slice(format!("POST /{seed}/{len}/{how} HTTP/1.1\r\nHost: a.test\r\n").as_bytes());
                        let sent = body(seed + 1, up);
                        if dice.below(3) == 0 {
                            bytes.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
                            bytes.extend_from_slice(&chunked(&sent, &mut dice));
                        } else {
                            bytes.extend_from_slice(format!("Content-Length: {up}\r\n\r\n").as_bytes());
                            bytes.extend_from_slice(&sent);
                        }
                        expected.push((seed, len, up));
                    }
                    let mut w = s.try_clone().unwrap();
                    let writer = std::thread::spawn(move || w.write_all(&bytes));
                    let mut open = true;
                    for (seed, len, up) in expected {
                        if !open {
                            break; // (what was sent behind it was not taken)
                        }
                        let r = read_resp(&mut s, &mut pending, false).unwrap_or_else(|| panic!("no answer to {seed}"));
                        assert_eq!((r.status, r.header("x-got")), (200, Some(format!("{up} true"))), "{seed}");
                        assert!(r.body == body(seed, len), "{seed}: {} bytes of {len}", r.body.len());
                        open = !r.header("connection").is_some_and(|c| c.eq_ignore_ascii_case("close"));
                    }
                    let _ = writer.join().unwrap();
                    if !open {
                        (s, pending) = (connect(front), Vec::new());
                    }
                }
            })
        })
        .collect();
    all.into_iter().for_each(|c| c.join().unwrap());
}

#[test]
fn bodies_of_all_sizes_arrive_whole_and_where_they_belong() {
    rt::block_on(async {
        let b = backend(origin);
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n", b.addr), HttpOptions::default());
        client(move || clients(p, 40, 30)).await;
        assert!(b.seen.borrow().iter().all(|s| s.head.starts_with("POST /")));
    });
}
