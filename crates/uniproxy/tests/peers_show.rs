//! `show peers`, `/peers.json` and the `uniproxy_peer_*` metrics show a session that is up, and
//! show it down when the other proxy goes away.

use std::thread;
use std::time::{Duration, Instant};

use crate::support::{api, free_port, get, start, write_config};

const TOKEN: &str = "a-token-of-the-tests-long-enough";

fn config(me: &str, site: u16, admin: u16, peers: [u16; 2]) -> String {
    format!(
        "listen:\n  http: \"127.0.0.1:{site}\"\n  admin: \"127.0.0.1:{admin}\"\napi:\n  token: {TOKEN}\n\
         peers:\n  pp:\n    localpeer: {me}\n    members:\n      pa: {{ address: \"127.0.0.1:{}\" }}\n      pb: {{ address: \"127.0.0.1:{}\" }}\n\
         stick_tables:\n  t: {{ type: ip, size: 1k, expire: 10m, store: [\"gpc0\"], peers: pp }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:9\"]\n    http_request:\n      - \"track-sc0 src table t\"\n",
        peers[0], peers[1]
    )
}

/// Waits until `check` holds for the text `read` returns, or fails with the last text.
fn wait_for(what: &str, mut read: impl FnMut() -> String, check: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let text = read();
        if check(&text) {
            return text;
        }
        assert!(Instant::now() < deadline, "{what}: last answer was\n{text}");
        thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn show_peers_metrics_and_json_show_a_session_up_and_down() {
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let _a = start(&write_config("show-a", &config("pa", sa, ma, [pa, pb])));
    let b = start(&write_config("show-b", &config("pb", sb, mb, [pa, pb])));

    let text = wait_for("show peers", || api(ma, TOKEN, "show peers"), |t| t.contains("id=pb(remote)") && t.contains("status=ESTA"));
    assert!(text.contains("id=pa(local)"), "{text}");
    assert!(text.contains("table: id=t"), "{text}");
    let metrics = wait_for(
        "metrics",
        || get(ma, "/metrics"),
        |m| m.contains("uniproxy_peer_up{section=\"pp\",peer=\"pb\"} 1"),
    );
    assert!(metrics.contains("uniproxy_peers_resync_complete{section=\"pp\"}"), "{metrics}");
    let json = get(ma, "/peers.json");
    assert!(json.contains("\"name\":\"pb\"") && json.contains("\"established\":true"), "{json}");

    drop(b);
    wait_for("metrics after B went away", || get(ma, "/metrics"), |m| m.contains("uniproxy_peer_up{section=\"pp\",peer=\"pb\"} 0"));
    let text = api(ma, TOKEN, "show peers");
    assert!(text.contains("status=NONE"), "{text}");
    assert!(api(ma, TOKEN, "show peers nope").contains("No such peers section"));
    assert!(api(ma, TOKEN, "show peers pp").contains("id=pb(remote)"), "a section by name shows its members");
    assert!(api(ma, TOKEN, "show peers dict").contains("dictionary"), "dict is refused, not ignored");
}
