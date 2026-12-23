//! Automatic HTTPS end to end: the binary gets a certificate from Pebble (Let's Encrypt's
//! test CA, validation always succeeds) and starts serving it without a restart.
//!
//! ACME_PEBBLE=1 cargo test -p uniproxy --test all -- acme:: --ignored --nocapture

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const IMAGE: &str = "ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef";
const BIN: &str = env!("CARGO_BIN_EXE_uniproxy");

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().expect("docker");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct Cleanup(String, Option<Child>, PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(c) = &mut self.1 {
            let _ = c.kill();
            let _ = c.wait();
        }
        docker(&["rm", "-fv", &self.0]);
        let _ = std::fs::remove_dir_all(&self.2);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Does a TLS handshake for `name` succeed, presenting a certificate for that name?
fn handshake_ok(port: u16, name: &str) -> bool {
    use rustls::pki_types::ServerName;
    let cfg = uniproxy_tls::client_config(uniproxy_tls::RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[]).unwrap();
    let name = name.to_string();
    uniproxy_rt::block_on(async move {
        let Ok(tcp) = uniproxy_rt::TcpStream::connect(std::net::SocketAddr::from(([127, 0, 0, 1], port))).await else { return false };
        let sni = ServerName::try_from(name).unwrap();
        uniproxy_rt::timeout(Duration::from_secs(3), uniproxy_tls::TlsClientStream::connect(tcp, sni, Arc::clone(&cfg)))
            .await
            .is_ok_and(|r| r.is_ok())
    })
}

#[test]
#[ignore]
fn tls_auto_site_gets_a_certificate_and_serves_it_without_restart() {
    if std::env::var_os("ACME_PEBBLE").is_none() {
        eprintln!("set ACME_PEBBLE=1 to run");
        return;
    }
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("acme-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let container = format!("uniproxy-e2e-pebble-{}", std::process::id());
    docker(&["rm", "-fv", &container]);
    docker(&["run", "-d", "--name", &container, "-e", "PEBBLE_VA_ALWAYS_VALID=1", "-e", "PEBBLE_VA_NOSLEEP=1", "-p", "127.0.0.1::14000", IMAGE]);
    let mut guard = Cleanup(container.clone(), None, tmp.clone());
    let pebble_port: u16 = docker(&["port", &container, "14000"])
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .expect("pebble port");
    let ca = tmp.join("pebble-root.pem");
    docker(&["cp", &format!("{container}:/test/certs/pebble.minica.pem"), ca.to_str().unwrap()]);

    let (http, https) = (free_port(), free_port());
    let config = tmp.join("uniproxy.yaml");
    std::fs::write(
        &config,
        format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\" }}\n\
             log: {{ access: off }}\n\
             tls: {{ acme_ca: \"https://localhost:{pebble_port}/dir\", storage: \"{}\" }}\n\
             sites:\n  auto.uniproxy-e2e.com:\n    to: [\"127.0.0.1:9\"]\n    tls: auto\n",
            tmp.join("storage").display()
        ),
    )
    .unwrap();

    // Pebble needs a moment before it answers.
    std::thread::sleep(Duration::from_secs(2));
    let child = Command::new(BIN)
        .arg("-c")
        .arg(&config)
        .args(["--threads", "2"])
        .env("UNIPROXY_ACME_CA_ROOT", &ca)
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    guard.1 = Some(child);

    let cert = tmp.join("storage/auto.uniproxy-e2e.com/cert.pem");
    let t = Instant::now();
    while !cert.exists() {
        assert!(t.elapsed() < Duration::from_secs(60), "no certificate after 60 s");
        std::thread::sleep(Duration::from_millis(200));
    }
    // The running process swaps the new certificate in.
    let t = Instant::now();
    while !handshake_ok(https, "auto.uniproxy-e2e.com") {
        assert!(t.elapsed() < Duration::from_secs(10), "issued certificate never served");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(!handshake_ok(https, "other.uniproxy-e2e.com"), "no certificate must be served for unknown names");
}
