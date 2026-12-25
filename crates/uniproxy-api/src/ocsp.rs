//! `show ssl ocsp-response`, `set ssl ocsp-response` and `show ssl ocsp-updates`: what their
//! answers look like (ssl_ocsp.c of HAProxy). The backend keeps the responses; this module says how
//! they are printed.

use std::fmt::Write as _;

/// One stapled response, as the backend reports it. Times are already printed: the backend has the
/// calendar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspEntry {
    /// The file of the certificate.
    pub path: String,
    /// The CertID as DER: the key of the entry.
    pub cert_id_der: Vec<u8>,
    pub name_hash: Vec<u8>,
    pub key_hash: Vec<u8>,
    pub serial: Vec<u8>,
    /// The response as base64 of its DER.
    pub response_base64: String,
    /// `May 27 15:43:38 2021 GMT`.
    pub this_update: String,
    /// `Oct 12 15:43:38 2048 GMT`.
    pub next_update: String,
    /// The same instant as `30/Jan/2023:00:08:09 +0000`, for `show ssl ocsp-updates`.
    pub next_update_log: String,
    /// Sorting key: when the response expires, seconds since the epoch.
    pub next_update_secs: i64,
    /// What the automatic update last did for the file.
    pub update: UpdateView,
}

/// The automatic update of one response, as `show ssl ocsp-updates` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdateView {
    /// The status number and its text, as HAProxy numbers them (0 is unknown).
    pub status: u8,
    pub status_text: String,
    pub successes: u32,
    pub failures: u32,
    /// The time of the last successful update, or `-`.
    pub last_update_log: String,
}

/// What the backend keeps for the certificate responses.
pub trait OcspFiles {
    /// Every stapled response, in no particular order.
    fn entries(&self) -> Vec<OcspEntry>;
    /// `set ssl ocsp-response`: `response` is the base64 of a DER OCSP response, with its line breaks
    /// or without them. Returns the answer, or HAProxy's error.
    fn set(&mut self, response: &str) -> Result<String, String>;
    /// `update ssl ocsp-response <file>`: asks for a new response of the file's certificate.
    fn ask_update(&mut self, file: &str) -> Result<String, String>;
}

/// `show ssl ocsp-response [text|base64]` format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspFormat {
    Default,
    Text,
    Base64,
}

/// `show ssl ocsp-response` with no ID: one block per entry.
pub fn render_list(entries: &[OcspEntry]) -> String {
    let mut out = String::from("# Certificate IDs\n");
    for e in entries {
        let _ = writeln!(out, "Certificate ID key : {}", hex_lower(&e.cert_id_der));
        let _ = writeln!(out, "Certificate path : {}", e.path);
        out.push_str("  Certificate ID:\n");
        let _ = writeln!(out, "    Issuer Name Hash: {}", hex_upper(&e.name_hash));
        let _ = writeln!(out, "    Issuer Key Hash: {}", hex_upper(&e.key_hash));
        let _ = writeln!(out, "    Serial Number: {}", serial_text(&e.serial));
    }
    out
}

/// `show ssl ocsp-response [text|base64] <id|path>`: the response of the entry whose key or path it
/// is. `None`: no entry has it.
pub fn render_one(entries: &[OcspEntry], format: OcspFormat, target: &str) -> Option<String> {
    let e = entries.iter().find(|e| e.path == target || hex_lower(&e.cert_id_der) == target.to_ascii_lowercase())?;
    Some(match format {
        OcspFormat::Base64 => format!("{}\n\n", e.response_base64),
        OcspFormat::Default | OcspFormat::Text => text(e),
    })
}

/// The text form. It is HAProxy's `OCSP_RESPONSE_print` for the parts that UniProxy reads: the
/// status, the CertID and the times. The responder and the produced time are not shown yet.
fn text(e: &OcspEntry) -> String {
    let mut out = String::new();
    out.push_str("OCSP Response Data:\n");
    out.push_str("    OCSP Response Status: successful (0x0)\n");
    out.push_str("    Response Type: Basic OCSP Response\n");
    out.push_str("    Responses:\n");
    out.push_str("    Certificate ID:\n");
    out.push_str("      Hash Algorithm: sha1\n");
    let _ = writeln!(out, "      Issuer Name Hash: {}", hex_upper(&e.name_hash));
    let _ = writeln!(out, "      Issuer Key Hash: {}", hex_upper(&e.key_hash));
    let _ = writeln!(out, "      Serial Number: {}", serial_text(&e.serial));
    out.push_str("    Cert Status: good\n");
    let _ = writeln!(out, "    This Update: {}", e.this_update);
    let _ = writeln!(out, "    Next Update: {}", e.next_update);
    out
}

/// `show ssl ocsp-updates`: a header and one line per entry, the soonest update first.
pub fn render_updates(entries: &[OcspEntry]) -> String {
    let mut sorted: Vec<&OcspEntry> = entries.iter().collect();
    sorted.sort_by_key(|e| e.next_update_secs);
    let mut out = String::from(
        "OCSP Certid | Path | Next Update | Last Update | Successes | Failures | Last Update Status | Last Update Status (str)\n",
    );
    for e in sorted {
        let u = &e.update;
        let last = if u.last_update_log.is_empty() { "-" } else { u.last_update_log.as_str() };
        let _ = writeln!(
            out,
            "{} | {} | {} | {} | {} | {} | {} | {}",
            hex_lower(&e.cert_id_der),
            e.path,
            e.next_update_log,
            last,
            u.successes,
            u.failures,
            u.status,
            u.status_text
        );
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// A serial number as OpenSSL writes it: hex, without leading zero bytes.
fn serial_text(serial: &[u8]) -> String {
    let trimmed: &[u8] = {
        let first = serial.iter().position(|&b| b != 0).unwrap_or(serial.len());
        &serial[first..]
    };
    if trimmed.is_empty() { "0".to_string() } else { hex_upper(trimmed) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> OcspEntry {
        OcspEntry {
            path: "/certs/a.pem".into(),
            cert_id_der: vec![0x30, 0x03, 0x0a, 0x01, 0xff],
            name_hash: vec![0x8a, 0x83],
            key_hash: vec![0xf6, 0x52],
            serial: vec![0x00, 0x10, 0x0a],
            response_base64: "MAMK".into(),
            this_update: "May 27 15:43:38 2021 GMT".into(),
            next_update: "Oct 12 15:43:38 2048 GMT".into(),
            next_update_log: "12/Oct/2048:15:43:38 +0000".into(),
            next_update_secs: 2_000,
            update: UpdateView::default(),
        }
    }

    #[test]
    fn the_list_gives_the_key_the_path_and_the_hashes_as_haproxy_prints_them() {
        let out = render_list(&[entry()]);
        assert_eq!(
            out,
            "# Certificate IDs\n\
             Certificate ID key : 30030a01ff\n\
             Certificate path : /certs/a.pem\n\
             \x20 Certificate ID:\n\
             \x20   Issuer Name Hash: 8A83\n\
             \x20   Issuer Key Hash: F652\n\
             \x20   Serial Number: 100A\n"
        );
    }

    #[test]
    fn one_response_is_found_by_key_or_path_and_printed_in_the_asked_format() {
        let es = [entry()];
        assert_eq!(render_one(&es, OcspFormat::Base64, "/certs/a.pem"), Some("MAMK\n\n".to_string()));
        assert_eq!(render_one(&es, OcspFormat::Base64, "30030A01FF"), Some("MAMK\n\n".to_string()), "the key in capitals too");
        assert!(render_one(&es, OcspFormat::Text, "/certs/b.pem").is_none());
        let text = render_one(&es, OcspFormat::Default, "/certs/a.pem").unwrap();
        assert!(text.starts_with("OCSP Response Data:\n"), "{text}");
        assert!(text.contains("Cert Status: good") && text.contains("Next Update: Oct 12 15:43:38 2048 GMT"), "{text}");
    }

    #[test]
    fn the_updates_list_has_a_header_and_is_sorted_by_next_update() {
        let mut later = entry();
        later.path = "/certs/later.pem".into();
        later.next_update_secs = 3_000;
        let out = render_updates(&[later, entry()]);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("OCSP Certid | Path | Next Update"));
        assert!(lines[1].contains("/certs/a.pem") && lines[2].contains("/certs/later.pem"), "{out}");
    }

    #[test]
    fn a_serial_of_zero_is_zero() {
        assert_eq!(serial_text(&[0]), "0");
        assert_eq!(serial_text(&[0, 0, 0x7f]), "7F");
    }
}
