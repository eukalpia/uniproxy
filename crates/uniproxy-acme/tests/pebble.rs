//! End-to-end: issue and renew against Pebble, Let's Encrypt's ACME test server, in Docker.
//!
//! Gated twice, so `cargo test` never runs it: `#[ignore]`, and the body returns early unless
//! `ACME_PEBBLE=1` is set. Run it with:
//!
//! ```text
//! ACME_PEBBLE=1 cargo test -p uniproxy-acme --test pebble -- --ignored --nocapture
//! ```
//!
//! The test starts `ghcr.io/letsencrypt/pebble` under its own container name, with a random
//! host port, and removes that container (and its anonymous volumes) when it finishes. It does
//! not touch other containers.
//!
//! Pebble runs with `PEBBLE_VA_ALWAYS_VALID=1`: its validation server treats every HTTP-01
//! challenge as passed and never fetches the token. So this test covers the protocol flow
//! (account, order, authorization, answer, finalize, download) but not the HTTP fetch of the
//! token. The HTTP fetch is covered by serving `ChallengeStore` from the listener and checking
//! the key authorization in unit tests; a real Pebble fetch needs challtestsrv for DNS and a
//! listener on the host that the container can reach.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_acme::{AcmeClient, AcmeConfig, ChallengeStore, RootsChoice, needs_renewal};

/// Pinned by digest: the `latest` tag moves, and the test should not change under us.
const IMAGE: &str = "ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef";

/// A running Pebble container. Removed on drop.
struct Pebble {
    name: String,
    /// Owns the CA scratch directory; removed with the struct.
    _dir: Scratch,
    directory_url: String,
    ca_pem: Vec<u8>,
}

impl Pebble {
    fn start() -> Pebble {
        let name = format!("uniproxy-acme-pebble-{}", std::process::id());
        let dir = scratch_dir("pebble-ca");
        // A stale container from an earlier run of this same process id, if any.
        docker(&["rm", "-fv", &name]);
        docker(&[
            "run",
            "-d",
            "--name",
            &name,
            "-e",
            "PEBBLE_VA_ALWAYS_VALID=1",
            "-e",
            "PEBBLE_VA_NOSLEEP=1",
            "-p",
            "127.0.0.1::14000",
            IMAGE,
        ]);
        let port = docker(&["port", &name, "14000"])
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse::<u16>().ok())
            .expect("docker port for 14000");
        let ca = dir.0.join("pebble.minica.pem");
        docker(&["cp", &format!("{name}:/test/certs/pebble.minica.pem"), ca.to_str().unwrap()]);
        let ca_pem = std::fs::read(&ca).expect("read Pebble root");
        Pebble {
            name,
            _dir: dir,
            // `localhost` is in Pebble's certificate SANs. Pebble builds its directory links
            // from the Host header, so the mapped port comes back in every URL.
            directory_url: format!("https://localhost:{port}/dir"),
            ca_pem,
        }
    }
}

impl Drop for Pebble {
    fn drop(&mut self) {
        docker(&["rm", "-fv", &self.name]);
    }
}

/// Runs `docker` and returns stdout. Panics with stderr on failure, so a missing daemon is
/// obvious in the test output.
fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().expect("run docker");
    assert!(
        out.status.success(),
        "docker {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A scratch directory under the system temp dir, removed on drop (keys are written there).
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch_dir(tag: &str) -> Scratch {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("uniproxy-acme-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn config(p: &Pebble, state: &Path, store: &ChallengeStore) -> AcmeConfig {
    let mut cfg = AcmeConfig::new(&p.directory_url, state, store.clone());
    cfg.roots = RootsChoice::CustomCaPem(p.ca_pem.clone());
    cfg.contact = vec!["mailto:acme-test@example.com".into()];
    cfg.agree_to_terms = true;
    cfg
}

/// Pebble may still be starting. Retry the directory fetch for up to a minute.
async fn client_when_ready(cfg: AcmeConfig) -> AcmeClient {
    let mut last = None;
    for _ in 0..60 {
        match AcmeClient::new(cfg.clone()).await {
            Ok(c) => return c,
            Err(e) => {
                last = Some(e);
                uniproxy_rt::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    panic!("Pebble did not come up: {}", last.unwrap());
}

fn not_after(cert_pem: &[u8]) -> SystemTime {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;
    let der = CertificateDer::from_pem_slice(cert_pem).expect("PEM");
    let (_, cert) = x509_parser::parse_x509_certificate(&der).expect("X.509");
    let secs = cert.validity().not_after.timestamp();
    UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).expect("after 1970"))
}

#[test]
#[ignore = "needs Docker and ACME_PEBBLE=1; see the module docs"]
fn issues_reuses_account_and_knows_when_to_renew() {
    if std::env::var("ACME_PEBBLE").as_deref() != Ok("1") {
        eprintln!("skipping: set ACME_PEBBLE=1 to run the Pebble test");
        return;
    }
    let pebble = Pebble::start();
    let state_guard = scratch_dir("state");
    let state = state_guard.0.clone();
    let store = ChallengeStore::new();
    let names = ["Uniproxy-Test.example.com", "www.uniproxy-test.example.com"];

    uniproxy_rt::block_on(async {
        // First run: creates the account and issues.
        let mut client = client_when_ready(config(&pebble, &state, &store)).await;
        let account = client.account_url().expect("account URL").to_string();
        let issued = client.issue(&names).await.expect("issue");
        println!("account: {account}");
        println!("issued: {:?}", issued);

        assert_eq!(issued.names, ["uniproxy-test.example.com", "www.uniproxy-test.example.com"]);
        // The pair is the current generation of the name's directory.
        let name_dir = state.join("uniproxy-test.example.com");
        assert_eq!(uniproxy_acme::pair_paths(&name_dir), (issued.cert_path.clone(), issued.key_path.clone()));
        assert_eq!(issued.cert_path.file_name().unwrap(), "cert.pem");
        assert_eq!(issued.key_path.file_name().unwrap(), "key.pem");

        let cert_pem = std::fs::read(&issued.cert_path).expect("cert.pem");
        let key_pem = std::fs::read_to_string(&issued.key_path).expect("key.pem");
        assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----"), "key is PKCS#8");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&issued.key_path), 0o600);
            assert_eq!(mode(&issued.cert_path), 0o644);
            assert_eq!(mode(&state.join("account.key.pem")), 0o600);
            assert_eq!(mode(&state.join("account.json")), 0o600);
        }

        // Fresh certificate: no renewal. Ten days before expiry: renewal.
        let now = SystemTime::now();
        assert!(!needs_renewal(&cert_pem, now), "fresh certificate should not renew");
        let end = not_after(&cert_pem);
        assert!(needs_renewal(&cert_pem, end - Duration::from_secs(86_400)), "last day should renew");

        // Second run with the same state directory: the account is reused.
        let again = client_when_ready(config(&pebble, &state, &store)).await;
        assert_eq!(again.account_url(), Some(account.as_str()), "account must be reused");
    });
}
