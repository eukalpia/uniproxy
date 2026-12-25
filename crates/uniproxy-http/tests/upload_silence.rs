//! A request body that stops: `timeouts.client` runs out when nothing moves. An empty DATA frame
//! moves nothing, so it must not start the wait again.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::support;

use support::h2c::Client;
use support::*;
use uniproxy_h2::frame::encode_data;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn site_with(server: SocketAddr, rest: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{server}\"]\n{rest}")
}

#[test]
fn empty_data_frames_do_not_keep_a_silent_upload_alive_over_http2() {
    let status = rt::block_on(async {
        let b = backend(|_| ok("never"));
        let p = proxy(&site_with(b.addr, "    timeouts: { idle: 1m, client: 400ms }\n"), HttpOptions::default());
        client(move || {
            let mut c = Client::connect(p);
            let s = c.head("POST", "a.test", "/", &[], false);
            // Empty frames keep coming for as long as the answer takes; the proxy must answer
            // while they do. The sender gives up on its own, so a proxy that never answers
            // does not leave it going.
            let mut w = c.s.try_clone().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let sending = stop.clone();
            let sender = std::thread::spawn(move || {
                let until = Instant::now() + Duration::from_secs(10);
                while !sending.load(Ordering::Relaxed) && Instant::now() < until {
                    let mut out = Vec::new();
                    encode_data(&mut out, s, false, &[]).unwrap();
                    if w.write_all(&out).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
            let status = c.status(s);
            stop.store(true, Ordering::Relaxed);
            let _ = sender.join();
            status
        })
        .await
    });
    assert_eq!(status, 408);
}
