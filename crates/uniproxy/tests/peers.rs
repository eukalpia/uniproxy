//! `peers` end to end: two proxies keep one stick table the same. Counters counted on one show up
//! on the other, one of them can go away and come back, and garbage on the peers port is refused
//! without harm.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use crate::support::{api, connect, free_port, start, write_config};

const TOKEN: &str = "a-token-of-the-tests-long-enough";

/// A backend that answers every request with an empty 200.
fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            thread::spawn(move || answer(s));
        }
    });
    port
}

fn answer(mut s: TcpStream) {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).unwrap_or(0) == 0 {
            return;
        }
        head.push(b[0]);
    }
    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
}

/// One request to the site on `port`; the answer is read to its end.
fn request(port: u16, host: &str) {
    let mut s = connect(port);
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).unwrap();
    let mut got = Vec::new();
    let mut b = [0u8; 256];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut b).expect("an answer");
        assert!(n > 0, "the proxy closed the connection");
        got.extend_from_slice(&b[..n]);
    }
}

/// The gpc0 of the entry for `key` in table `t`, as the proxy on `admin` shows it.
fn gpc0(admin: u16, key: &str) -> Option<u64> {
    let dump = api(admin, TOKEN, "show table t");
    let line = dump.lines().find(|l| l.contains(&format!("key={key} ")))?;
    let v = line.split_whitespace().find_map(|w| w.strip_prefix("gpc0="))?;
    v.parse().ok()
}

/// Waits until the proxy on `admin` shows `want` for the key, or fails.
fn wait_gpc0(admin: u16, key: &str, want: u64) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if gpc0(admin, key) == Some(want) {
            return;
        }
        assert!(Instant::now() < deadline, "gpc0 of {key} on {admin}: wanted {want}, have {:?}", gpc0(admin, key));
        thread::sleep(Duration::from_millis(50));
    }
}

/// Config of the proxy called `me`, with the other one as its peer.
fn config(me: &str, site: u16, admin: u16, peers: [u16; 2], backend: u16) -> String {
    config_tls(me, site, admin, peers, backend, "")
}

/// Like [`config`], with the `tls` lines of the peers section (indented under it) in `tls`.
fn config_tls(me: &str, site: u16, admin: u16, peers: [u16; 2], backend: u16, tls: &str) -> String {
    let (a, b) = (peers[0], peers[1]);
    format!(
        "listen:\n  http: \"127.0.0.1:{site}\"\n  admin: \"127.0.0.1:{admin}\"\napi:\n  token: {TOKEN}\n\
         peers:\n  pp:\n    localpeer: {me}\n{tls}    members:\n      pa: {{ address: \"127.0.0.1:{a}\" }}\n      pb: {{ address: \"127.0.0.1:{b}\" }}\n\
         stick_tables:\n  t: {{ type: ip, size: 1k, expire: 10m, store: [\"gpc0\", \"http_req_rate(10s)\"], peers: pp }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:{backend}\"]\n    http_request:\n      - \"track-sc0 src table t\"\n      - \"sc-inc-gpc0(0)\"\n",
    )
}

#[test]
fn counters_are_seen_on_the_other_proxy_and_come_back_after_a_restart() {
    let be = backend();
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let cfg_a = write_config("peers-a", &config("pa", sa, ma, [pa, pb], be));
    let cfg_b = write_config("peers-b", &config("pb", sb, mb, [pa, pb], be));
    let _a = start(&cfg_a);
    let b = start(&cfg_b);

    for _ in 0..5 {
        request(sa, "a.test");
    }
    wait_gpc0(mb, "127.0.0.1", 5);

    // One goes away: the other keeps counting, and the one that comes back learns all of it.
    drop(b);
    for _ in 0..3 {
        request(sa, "a.test");
    }
    assert_eq!(gpc0(ma, "127.0.0.1"), Some(8));
    let _b = start(&cfg_b);
    wait_gpc0(mb, "127.0.0.1", 8);
}

#[test]
fn garbage_and_strangers_on_the_peers_port_do_not_harm_the_table() {
    let be = backend();
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let cfg_a = write_config("peers-g-a", &config("pa", sa, ma, [pa, pb], be));
    let cfg_b = write_config("peers-g-b", &config("pb", sb, mb, [pa, pb], be));
    let _a = start(&cfg_a);
    let _b = start(&cfg_b);

    // Noise on A's peers port: random bytes, and a hello for a name that is not a member.
    for payload in [&b"\x00\xffgarbage"[..], &b"HAProxy-peers stranger 1 1\n"[..]] {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", pa)) {
            let _ = s.write_all(payload);
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut sink = [0u8; 64];
            let _ = s.read(&mut sink);
        }
    }

    for _ in 0..4 {
        request(sa, "a.test");
    }
    wait_gpc0(mb, "127.0.0.1", 4);
}

/// A reload keeps the counters: the new process gets the table from the old one, which teaches
/// it at shutdown. The other proxy is gone before the reload, so the only source left is the old
/// process itself.
#[test]
fn counters_survive_a_reload_without_the_other_proxy() {
    let be = backend();
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let cfg_a = write_config("peers-r-a", &config("pa", sa, ma, [pa, pb], be));
    let cfg_b = write_config("peers-r-b", &config("pb", sb, mb, [pa, pb], be));
    let a = start(&cfg_a);
    let b = start(&cfg_b);
    for _ in 0..5 {
        request(sb, "a.test");
    }
    wait_gpc0(ma, "127.0.0.1", 5);
    drop(a);

    let status = std::process::Command::new("kill").args(["-HUP", &b.0.id().to_string()]).status().unwrap();
    assert!(status.success());
    // The new worker serves from the start; its table must hold the 5 counted before the reload.
    wait_gpc0(mb, "127.0.0.1", 5);
    for _ in 0..2 {
        request(sb, "a.test");
    }
    wait_gpc0(mb, "127.0.0.1", 7);
}

/// A CA and one certificate for 127.0.0.1 signed by it: the peers of this test trust each other
/// through it, both ways.
/// A CA, and for each member of the section a certificate that names it, as the proxy requires
/// of a peer over TLS. Each one also has `localhost` and 127.0.0.1, for the name the other side
/// dials. Returns the CA and (certificate, key) of each member.
fn peers_ca() -> (String, Vec<(String, String)>) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["peers-test-ca".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let members = ["pa", "pb"].map(|name| {
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec![name.to_string()]).unwrap();
        leaf_params.subject_alt_names = vec![
            SanType::DnsName(name.try_into().unwrap()),
            SanType::DnsName("localhost".try_into().unwrap()),
            SanType::IpAddress([127, 0, 0, 1].into()),
        ];
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        (leaf.pem(), leaf_key.serialize_pem())
    });
    (ca.pem(), members.to_vec())
}

#[test]
fn any_name_lets_both_members_share_one_certificate() {
    // HAProxy checks no name: one certificate for every member replicates, with any_name: true.
    let be = backend();
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let (ca, members) = peers_ca();
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let id = std::process::id();
    let write = |name: &str, text: &str| {
        let p = dir.join(format!("{name}-{id}.pem"));
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    };
    let (cert, key) = &members[0];
    let tls = format!(
        "    tls: {{cert: \"{}\", key: \"{}\", ca: \"{}\", any_name: true}}\n",
        write("peers-shared-cert", cert),
        write("peers-shared-key", key),
        write("peers-shared-ca", &ca)
    );
    let _a = start(&write_config("peers-shared-a", &config_tls("pa", sa, ma, [pa, pb], be, &tls)));
    let _b = start(&write_config("peers-shared-b", &config_tls("pb", sb, mb, [pa, pb], be, &tls)));
    for _ in 0..3 {
        request(sa, "a.test");
    }
    wait_gpc0(mb, "127.0.0.1", 3);
}

#[test]
fn over_tls_the_counters_replicate_and_a_plain_stranger_gets_no_session() {
    let be = backend();
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let (ca, members) = peers_ca();
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let id = std::process::id();
    let write = |name: &str, text: &str| {
        let p = dir.join(format!("{name}-{id}.pem"));
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    };
    let ca_file = write("peers-tls-ca", &ca);
    let tls_of = |member: &str, (cert, key): &(String, String)| {
        format!(
            "    tls: {{cert: \"{}\", key: \"{}\", ca: \"{ca_file}\"}}\n",
            write(&format!("peers-tls-cert-{member}"), cert),
            write(&format!("peers-tls-key-{member}"), key)
        )
    };
    let cfg_a = write_config("peers-tls-a", &config_tls("pa", sa, ma, [pa, pb], be, &tls_of("pa", &members[0])));
    let cfg_b = write_config("peers-tls-b", &config_tls("pb", sb, mb, [pa, pb], be, &tls_of("pb", &members[1])));
    let _a = start(&cfg_a);
    let _b = start(&cfg_b);

    // A stranger without TLS reaches the port and must not be given a session.
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", pa)) {
        let _ = s.write_all(b"HAProxy-peers plain 1 1\n");
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        assert!(!got.starts_with(b"0"), "a plain peer got a status line: {got:?}");
    }

    for _ in 0..3 {
        request(sa, "a.test");
    }
    wait_gpc0(mb, "127.0.0.1", 3);
}

/// At a stop there is no new process to teach. The master still holds the port, so nobody refuses the attempt.
#[test]
fn a_stop_over_tls_does_not_wait_for_a_process_that_does_not_come() {
    let (ca, members) = peers_ca();
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let write = |name: &str, text: &str| {
        let p = dir.join(format!("{name}-{}.pem", std::process::id()));
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    };
    let (cert, key) = &members[0];
    let tls = format!("    tls: {{cert: \"{}\", key: \"{}\", ca: \"{}\"}}\n", write("peers-stop-cert", cert), write("peers-stop-key", key), write("peers-stop-ca", &ca));
    let (site, be) = (free_port(), backend());
    let mut a = start(&write_config("peers-stop", &config_tls("pa", site, free_port(), [free_port(), free_port()], be, &tls)));
    request(site, "a.test");
    let since = Instant::now();
    crate::support::master::kill("-TERM", a.0.id());
    assert!(a.0.wait().unwrap().success());
    assert!(since.elapsed() < Duration::from_secs(4), "{:?}", since.elapsed());
}
