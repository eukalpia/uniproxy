//! Marks on packets need a right that few processes have. (Linux only: elsewhere the rule itself is
//! an error.)

use std::process::Command;

use crate::support::{BIN, free_port, write_config};

#[test]
fn marks_without_the_right_stop_the_start() {
    if uniproxy_rt::may_mark().is_ok() {
        return; // as root
    }
    let sites = "sites: { a.test: { to: \"127.0.0.1:1\", tls: off } }\n";
    let front = format!("listen: {{ http: \"127.0.0.1:{}\", tcp_request: [\"session set-fc-mark 7\"] }}\nlog: {{ access: off }}\n{sites}", free_port());
    let tcp = format!("tcp: [{{ listen: \"127.0.0.1:{}\", to: [\"127.0.0.1:1\"], tcp_request: [\"content set-fc-mark 7\"] }}]\n", free_port());
    let back = format!("listen: {{ http: \"127.0.0.1:{}\" }}\n{}", free_port(), sites.replace("tls: off", "tls: off, http_request: [\"set-bc-mark 7\"]"));
    for (name, text) in [("marks-front", front), ("marks-tcp", tcp), ("marks-back", back)] {
        let config = write_config(name, &text);
        // The file is right: another process may have the right.
        assert!(Command::new(BIN).arg("--check").arg("-c").arg(&config).output().unwrap().status.success(), "{name}");
        let out = Command::new(BIN).arg("-c").arg(&config).args(["--threads", "1"]).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && said.contains("needs CAP_NET_ADMIN"), "{name}: {said}");
    }
}
