//! A full gate turns HTTP/3 clients away, also one whose address has been shown by a Retry.

use std::time::Duration;

use crate::support;

use support::front3::front3;
use support::h3c::Client;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

#[test]
fn a_client_that_has_shown_its_address_is_refused_by_a_full_gate() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        // One connection at a time, and every client is asked to show its address first.
        let yaml = format!(
            "limits: {{ max_connections: 1 }}\nlisten:\n  http3: on\n  acls: {{ here: \"src 127.0.0.1\" }}\n  quic_initial:\n      - \"send-retry if here\"\nsites:\n{}",
            site("a.test", b.addr)
        );
        let svc = service(&yaml, HttpOptions::default());
        let addr = front3(&svc, &["a.test"], None, Settings::default());
        let hasty = || Settings { handshake_timeout: Duration::from_millis(400), ..Settings::default() };
        // The first one takes the only place.
        let first = Client::connect(addr, "a.test").await;
        assert_eq!(first.read(first.send("GET", "a.test", "/", &[], None)).await.status, 200);
        // The second one is accepted by QUIC and waits for a place, so the gate is full.
        let _waiting = Client::connect_with(addr, "a.test", hasty()).await.expect("the second one is let into QUIC");
        // The third one has shown its address, and must not be let past the full gate.
        let third = Client::connect_with(addr, "a.test", hasty()).await;
        assert!(third.is_err(), "a client that is refused by a full gate is not let in");
    });
}
