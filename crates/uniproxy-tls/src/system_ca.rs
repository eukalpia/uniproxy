//! `@system-ca`: the CA certificates of the system, read from the usual places (HAProxy uses
//! OpenSSL's default paths). No store is queried: the first place that exists is the answer.

use std::path::Path;

/// The system CA certificates as one PEM. `SSL_CERT_FILE`, then `SSL_CERT_DIR` (colon-separated),
/// then the bundles that the common distributions install.
pub fn system_ca_pem() -> Result<Vec<u8>, String> {
    if let Some(pem) = std::env::var_os("SSL_CERT_FILE").and_then(|file| std::fs::read(file).ok()) {
        return Ok(pem);
    }
    if let Some(dirs) = std::env::var_os("SSL_CERT_DIR") {
        let mut pem = Vec::new();
        for dir in std::env::split_paths(&dirs) {
            pem.extend(dir_pem(&dir));
        }
        if !pem.is_empty() {
            return Ok(pem);
        }
    }
    const BUNDLES: [&str; 4] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    for path in BUNDLES {
        if let Ok(pem) = std::fs::read(path) {
            return Ok(pem);
        }
    }
    Err("no system CA bundle found (SSL_CERT_FILE, SSL_CERT_DIR, or a bundle in /etc/ssl or /etc/pki)".into())
}

/// The `.pem` and `.crt` files of a directory, in name order.
fn dir_pem(dir: &Path) -> Vec<u8> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut names: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("pem" | "crt"))).collect();
    names.sort();
    names.iter().filter_map(|p| std::fs::read(p).ok()).flatten().collect()
}

#[cfg(test)]
mod tests {
    /// Where the machine keeps its CA certificates, when it keeps them in a file: the answer is
    /// PEM certificates. A machine with no such file says so.
    #[test]
    fn the_system_roots_are_pem_certificates_or_an_error_that_says_so() {
        match super::system_ca_pem() {
            Ok(pem) => assert!(String::from_utf8_lossy(&pem).contains("BEGIN CERTIFICATE")),
            Err(e) => assert!(e.contains("no system CA bundle"), "{e}"),
        }
    }
}
