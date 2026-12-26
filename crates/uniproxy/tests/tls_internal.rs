//! `tls: internal` in the running binary: clients that trust the root trust the sites, over reloads and
//! crashes, and the key of the root is nowhere but in its file.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use rustls::pki_types::ServerName;
use uniproxy_tls::{RootsChoice, client_config};

use crate::support::master::Master;
use crate::support::{BIN, connect, free_port, get, tls, write_config};

/// A configuration with its ports, and a storage of its own that is removed at the end.
struct Place {
    storage: PathBuf,
    config: PathBuf,
    http: u16,
    https: u16,
    admin: u16,
}

impl Place {
    fn new(tag: &str) -> Place {
        let storage = std::env::temp_dir().join(format!("uniproxy-tls-internal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&storage);
        let (http, https, admin) = (free_port(), free_port(), free_port());
        let mut text = format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\ntls: {{ storage: \"{}\" }}\nrun: {{ node: web-1 }}\nsites:\n",
            storage.display()
        );
        for host in ["app.internal", "\"*.nas.lan\""] {
            text.push_str(&format!("  {host}:\n    tls: internal\n    routes: [{{ to: \"127.0.0.1:1\", health: off, http_request: [\"return status 200 content-type text/plain string hello\"] }}]\n"));
        }
        Place { config: write_config(&format!("tls-internal-{tag}"), &text), storage, http, https, admin }
    }

    fn root_file(&self) -> PathBuf {
        self.storage.join("_internal/root-with-key.pem")
    }

    fn run(&self, option: &str) -> Output {
        Command::new(BIN).arg("-c").arg(&self.config).arg(option).output().unwrap()
    }

    /// What `uniproxy --ca-cert` prints.
    fn root(&self) -> String {
        let out = self.run("--ca-cert");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// The answer of the site `name` to a client that trusts only `root`. `None`: it does not trust the site.
    fn trusted(&self, name: &str, root: &str) -> Option<String> {
        let config = client_config(RootsChoice::CustomCaPem(root.as_bytes().to_vec()), &[]).unwrap();
        let mut sock = connect(self.https);
        let mut conn = rustls::ClientConnection::new(config, ServerName::try_from(name.to_owned()).unwrap()).unwrap();
        conn.complete_io(&mut sock).ok()?;
        Some(tls::talk(rustls::StreamOwned::new(conn, sock), &format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n")))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.storage);
    }
}

#[test]
fn who_has_the_root_trusts_the_sites_also_after_a_reload_and_a_crash() {
    let at = Place::new("trusted");
    let m = Master::start(&at.config);
    let root = at.root();
    assert!(root.starts_with("-----BEGIN CERTIFICATE-----") && root.matches("-----BEGIN").count() == 1, "{root}");
    assert_eq!(get(at.admin, "/ca.pem"), root);
    for name in ["app.internal", "photos.nas.lan"] {
        let said = at.trusted(name, &root).unwrap_or_else(|| panic!("{name} is not trusted"));
        assert!(said.starts_with("HTTP/1.1 200") && said.ends_with("hello"), "{said}");
    }
    let elsewhere = Place::new("trusted-other");
    let other = Master::start(&elsewhere.config);
    assert!(at.trusted("app.internal", &elsewhere.root()).is_none(), "the root of another server");
    drop(other);
    // Plain HTTP leads to HTTPS, as for every site that has it.
    let mut plain = connect(at.http);
    plain.write_all(b"GET /x HTTP/1.1\r\nHost: app.internal\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    plain.read_to_string(&mut said).unwrap();
    assert!(said.starts_with("HTTP/1.1 308") && said.contains(&format!("location: https://app.internal:{}/x", at.https)), "{said}");

    let first = tls::seen(at.https, "app.internal").unwrap();
    m.reload();
    m.reload();
    assert_eq!(at.root(), root);
    assert!(at.trusted("app.internal", &root).is_some());
    m.crash();
    assert_eq!((at.root(), get(at.admin, "/ca.pem")), (root.clone(), root.clone()));
    assert!(at.trusted("app.internal", &root).is_some());
    assert_ne!(tls::seen(at.https, "app.internal").unwrap(), first, "the certificates of the sites are not kept");
    assert_eq!(m.times("root certificate of its own now"), 1, "{}", m.said().join("\n"));

    // The keys are in files that only the owner can read, and in nothing that was said.
    let files: Vec<_> = std::fs::read_dir(at.storage.join("_internal")).unwrap().map(|e| e.unwrap()).collect();
    assert_eq!(files.len(), 3, "the root, the intermediate and the lock: {files:?}");
    assert!(files.iter().all(|f| f.metadata().unwrap().permissions().mode() & 0o077 == 0));
    let text = std::fs::read_to_string(at.root_file()).unwrap();
    let key = text.split("-----BEGIN PRIVATE KEY-----").nth(1).unwrap().lines().nth(1).unwrap();
    assert!(!m.said().join("\n").contains(key) && !root.contains(key));
}

#[test]
fn nothing_is_made_by_looking() {
    let at = Place::new("looking");
    let out = at.run("--check");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = at.run("--ca-cert");
    assert!(!out.status.success() && out.stdout.is_empty());
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(said.contains("no root in") && said.contains("tls.storage"), "{said}");
    assert!(!at.storage.exists());
}

/// Another root would be one that no client trusts: whoever serves goes on, and nobody makes one.
#[test]
fn a_damaged_root_stops_a_reload_and_a_start_and_not_who_serves() {
    let at = Place::new("damaged");
    let mut m = Master::start(&at.config);
    let (root, whole) = (at.root(), std::fs::read_to_string(at.root_file()).unwrap());
    let damaged = whole.replace("-----END PRIVATE KEY-----", "");
    std::fs::write(at.root_file(), &damaged).unwrap();
    let before = m.worker();
    crate::support::master::kill("-HUP", m.pid());
    m.hears("root-with-key.pem is damaged");
    assert_eq!(m.worker(), before);
    assert!(at.trusted("app.internal", &root).is_some());
    m.stop();
    let out = Command::new(BIN).arg("-c").arg(&at.config).arg("--no-supervisor").output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    let key = whole.split("-----BEGIN PRIVATE KEY-----").nth(1).unwrap().lines().nth(1).unwrap();
    assert!(!out.status.success() && said.contains("is damaged") && !said.contains(key), "{said}");
    assert_eq!(std::fs::read_to_string(at.root_file()).unwrap(), damaged);
}

/// A name that is only for the network inside is often at an address of its own.
#[test]
fn a_site_on_a_further_address_has_one_too() {
    let mut at = Place::new("further");
    let further = free_port();
    let text = std::fs::read_to_string(&at.config).unwrap();
    let text = text.replacen(", admin:", &format!(", more: {{ inside: {{ address: \"127.0.0.1:{further}\", tls: true }} }}, admin:"), 1)
        + "  both.internal:\n    tls: internal\n    to: \"127.0.0.1:1\"\n    health: off\n"
        + &["both.internal", "db.internal"].map(|host| format!("  \"{host}@inside\":\n    tls: internal\n    routes: [{{ to: \"127.0.0.1:1\", health: off, http_request: [\"return status 200 content-type text/plain string inside\"] }}]\n")).concat();
    at.config = write_config("tls-internal-further", &text);
    let m = Master::start(&at.config);
    let root = at.root();
    let main = std::mem::replace(&mut at.https, further);
    for name in ["both.internal", "db.internal"] {
        assert!(at.trusted(name, &root).is_some_and(|said| said.ends_with("inside")), "{name}");
    }
    assert_eq!(tls::seen(main, "both.internal").unwrap(), tls::seen(further, "both.internal").unwrap(), "one for both places");
    assert!(tls::seen(main, "db.internal") != tls::seen(further, "db.internal"), "it is not shown on the main address");
    m.crash();
    assert!(at.trusted("db.internal", &root).is_some());
}
