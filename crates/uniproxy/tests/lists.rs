//! Maps and ACL files that rules change: what is checked at start.

#[path = "support/mod.rs"]
mod support;

use std::process::Command;

use support::{BIN, write_config};

fn check(name: &str, yaml: &str) -> (bool, String) {
    let c = write_config(name, yaml);
    let out = Command::new(BIN).arg("-c").arg(&c).arg("--check").output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The list may be read by any site, before or after the rule; a name that nobody reads is a
/// typing error, which HAProxy lets pass.
#[test]
fn a_rule_for_a_list_that_nothing_reads_is_an_error() {
    let yaml = |read: &str| {
        format!(
            "sites:\n  a.test:\n    to: 127.0.0.1:1\n    http_request:\n      - \"add-acl(virt@trap) %[src] if {{ path /.env }}\"\n  \
             b.test:\n    to: 127.0.0.1:1\n    http_request:\n      - \"deny if {{ src -f virt@{read} }}\"\n"
        )
    };
    let (ok, err) = check("lists-read", &yaml("trap"));
    assert!(ok, "{err}");
    let (ok, err) = check("lists-misspelt", &yaml("tarp"));
    assert!(!ok && err.contains("trap"), "{err}");
}
