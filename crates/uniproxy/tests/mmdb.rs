//! `mmdb(file,path)` in the program itself: in the rules of a TCP listener and in the lines of the log, with a file
//! that is replaced while it runs.

use std::io::{Read, Write};
use std::path::PathBuf;

use crate::support::master::{Master, PATIENCE, kill, wait_for};
use crate::support::{connect, free_port, write_config};

/// A database in which the lower half of all IPv4 addresses, with 127.0.0.1, is in this country.
fn country(code: &str) -> Vec<u8> {
    let mut file = vec![0, 0, 17, 0, 0, 1];
    file.extend([0; 16]);
    file.extend([b"\xe1\x47country\xe1\x48iso_code\x42", code.as_bytes()].concat());
    file.extend(b"\xab\xcd\xefMaxMind.com\xe4\x5bbinary_format_major_version\xa1\x02\x4aip_version\xa1\x04\x4anode_count\xa1\x01\x4brecord_size\xa1\x18");
    file
}

#[test]
fn a_new_database_comes_with_a_reload_and_a_broken_one_does_not() {
    let (tcp, http) = (free_port(), free_port());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let (name, log) = (format!("mmdb-{}.mmdb", std::process::id()), dir.join(format!("mmdb-{}.log", std::process::id())));
    let of = format!("%[src,mmdb({name},country.iso_code)]");
    let text = format!(
        "log: {{ access: \"{}\", format: json, fields: {{ country: \"{of}\" }}, tcp_format: \"tcp {of}\" }}\nlisten: {{ http: \"127.0.0.1:{http}\" }}\n\
         sites:\n  \"*\":\n    to: \"127.0.0.1:1\"\n    health: off\n    http_request: [\"return status 200 content-type text/plain string hi\"]\n\
         tcp:\n  - listen: \"127.0.0.1:{tcp}\"\n    return: \"{of}\"\n",
        log.display()
    );
    let config = write_config("mmdb", &text);
    // (A relative name is one beside the configuration.)
    let file = config.parent().unwrap().join(&name);
    std::fs::write(&file, country("FR")).unwrap();
    let asked = || {
        let mut said = String::new();
        connect(tcp).read_to_string(&mut said).unwrap();
        said
    };
    let greeted = || {
        let (mut s, mut said) = (connect(http), String::new());
        s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
        s.read_to_string(&mut said).unwrap();
        said.ends_with("hi")
    };
    let mut m = Master::start(&config);
    assert_eq!(asked(), "FR");
    assert!(greeted());

    std::fs::write(&file, country("DE")).unwrap();
    assert_eq!(asked(), "FR", "nobody has asked for a reload");
    kill("-HUP", m.pid());
    wait_for("the new database", PATIENCE, || asked() == "DE");
    // (The new worker serves before the master has said so.)
    m.hears("reloaded: worker");

    let before = m.worker();
    std::fs::write(&file, &country("SE")[..40]).unwrap();
    kill("-HUP", m.pid());
    m.hears("is no MaxMind database");
    assert_eq!((m.worker(), asked()), (before, "DE".into()));
    assert!(greeted());
    m.stop();

    let lines = std::fs::read_to_string(&log).unwrap();
    for part in ["\"country\":\"FR\"}", "\"country\":\"DE\"}", "tcp FR\n", "tcp DE\n"] {
        assert!(lines.contains(part), "{part}: {lines}");
    }
    let _ = (std::fs::remove_file(&file), std::fs::remove_file(&log));
}
