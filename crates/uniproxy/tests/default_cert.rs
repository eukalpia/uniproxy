//! `tls.default_cert`: who asks the HTTPS listener for a name without a certificate, or for none,
//! gets this one; without it they are refused.

use std::path::PathBuf;
use std::process::Command;

use crate::support::tls::{leaf, seen};
use crate::support::{BIN, free_port, start, write_config};

/// A configuration with the HTTPS site `a.test`, whose certificate is `cert`, and the block `tls`.
fn config(name: &str, https: u16, cert: &str, tls: &str) -> PathBuf {
    let (http, text) = (free_port(), "to: [\"127.0.0.1:9\"]");
    write_config(
        name,
        &format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\" }}\ntls: {{ {tls} }}\n\
             sites:\n  a.test:\n    {text}\n    tls: {{ cert: \"{cert}\", key: \"{cert}\" }}\n"
        ),
    )
}

#[test]
fn unknown_names_get_the_default_certificate_or_are_refused() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("default-cert-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, d) = (leaf(&["a.test"]), leaf(&["default.test"]));
    let file = |name: &str| dir.join(name).display().to_string();
    let (a_pem, d_pem) = (file("a.pem"), file("d.pem"));
    std::fs::write(&a_pem, a.both()).unwrap();
    std::fs::write(&d_pem, d.both()).unwrap();

    // Another file; the file of a site (as from haproxy.cfg, where the first `crt` is the default
    // one); none.
    for (n, (default, unknown)) in [(Some(&d_pem), Some(&d.der)), (Some(&a_pem), Some(&a.der)), (None, None)].into_iter().enumerate() {
        let https = free_port();
        let tls = default.map(|path| format!("default_cert: \"{path}\"")).unwrap_or_default();
        let _running = start(&config(&format!("default-cert-{n}"), https, &a_pem, &tls));
        assert_eq!(seen(https, "a.test").as_ref(), Some(&a.der), "a name with its own certificate");
        assert_eq!(seen(https, "unknown.test").as_ref(), unknown, "{default:?}");
        assert_eq!(seen(https, "127.0.0.1").as_ref(), unknown, "without SNI: {default:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_default_certificate_that_does_not_read_is_named() {
    let config = config("default-missing", 5002, "/no/a.pem", "default_cert: /no/such-default.pem");
    let out = Command::new(BIN).arg("--check").arg("-c").arg(&config).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains("tls.default_cert: /no/such-default.pem"), "{said}");
}
