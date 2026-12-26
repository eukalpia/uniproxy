//! `listen.command_sockets`: HAProxy's `stats socket`.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn read(sockets: &str) -> Result<Listen, String> {
    let text = format!("listen:\n  command_sockets:\n{sockets}sites:\n  a.com:\n    to: a:1\n");
    let config = from_yaml(&text, "t.yaml").map_err(|all| all.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"));
    config.map(|c| c.listen)
}

fn load(sockets: &str) -> Listen {
    read(sockets).unwrap_or_else(|e| panic!("{sockets}{e}"))
}

fn error(sockets: &str) -> String {
    read(sockets).expect_err(sockets)
}

#[test]
fn a_socket_is_an_address_or_says_what_may_be_done_there() {
    let listen = load(concat!(
        "    - unix:/run/a.sock\n",
        "    - { address: \"unix:/run/b.sock\", level: admin, mode: 660, user: root, group: ops, severity_output: number, backlog: 10 }\n",
        "    - { address: \"127.0.0.1:9999\", level: user }\n",
        "    - \"[::1]:9999\"\n",
    ));
    let [a, b, c, d] = listen.command_sockets.as_slice() else { panic!("{listen:?}") };
    // As in HAProxy.
    assert_eq!((a.level, a.severity_output, a.opts.mode), (AccessLevel::Operator, SeverityOutput::None, None));
    assert_eq!((b.level, b.severity_output, b.opts.mode, b.opts.backlog), (AccessLevel::Admin, SeverityOutput::Number, Some(0o660), Some(10)));
    assert_eq!((b.opts.user.as_deref(), b.opts.group.as_deref()), (Some("root"), Some("ops")));
    assert_eq!((c.level, d.address.to_string().as_str()), (AccessLevel::User, "[::1]:9999"));
    assert!(load("    []\n").command_sockets.is_empty());
}

/// The protocol knows neither passwords nor encryption.
#[test]
fn a_port_for_other_machines_needs_a_token_or_a_word_that_it_is_meant() {
    for address in ["10.0.0.1:9999", ":9999", "0.0.0.0:9999", "[::]:9999", "[2001:db8::1]:9999"] {
        for bad in [format!("    - \"{address}\"\n"), format!("    - {{ address: \"{address}\", level: user }}\n"), format!("    - {{ address: \"{address}\", insecure: false }}\n")] {
            let e = error(&bad);
            assert!(e.contains("t.yaml:3:7") && e.contains("открыт другим машинам, а token нет"), "{e}");
            assert!(e.contains("HAProxy так разрешает") && e.contains("insecure: true") && e.contains("auth <токен>"), "{e}");
        }
        let token = "0123456789abcdef01234567";
        let ok = load(&format!("    - {{ address: \"{address}\", token: {token}, level: admin }}\n"));
        assert_eq!(ok.command_sockets[0].token, Some(Secret(token.into())));
        assert!(!format!("{ok:?}").contains(token));
        assert!(load(&format!("    - {{ address: \"{address}\", insecure: true }}\n")).command_sockets[0].insecure);
    }
    // These are this machine.
    for address in ["127.0.0.1:9999", "127.5.5.5:9999", "[::1]:9999", "[::ffff:127.0.0.1]:9999", "unix:/a"] {
        load(&format!("    - \"{address}\"\n"));
    }
}

#[test]
fn what_is_wrong_is_told_with_its_place() {
    for (sockets, place, says) in [
        ("    - { address: unix:/a, level: root }\n", "t.yaml:3:34", "level: бывает user, operator или admin"),
        ("    - { address: unix:/a, severity_output: loud }\n", "t.yaml:3:", "severity_output: бывает none, number или string"),
        ("    - { address: unix:/a, token: short }\n", "t.yaml:3:34", "не короче 24"),
        ("    - { address: unix:/a, mode: 9 }\n", "t.yaml:3:33", "mode"),
        ("    - { address: \"127.0.0.1:1\", mode: 600 }\n", "t.yaml:3:", "нет параметра mode"),
        ("    - { level: admin }\n", "t.yaml:3:", "address"),
        ("    - { address: unix:/a, proxy_protocol: accept }\n", "t.yaml:3:", "proxy_protocol"),
        ("    - { address: unix:/a, name: x }\n", "t.yaml:3:", "name"),
        ("    - unix:/a\n    - unix:/a\n", "t.yaml:4:7", "уже занят"),
        ("    - \"127.0.0.1:80\"\n", "t.yaml:", "уже занят"),
        ("    - localhost:99\n", "t.yaml:3:7", "адрес listen должен быть"),
    ] {
        let e = error(sockets);
        assert!(e.contains(place) && e.contains(says), "{sockets}: {e}");
    }
    assert!(error("    unix:/a\n").contains("ожидался список"));
    assert!(error(&"    - unix:/a\n".repeat(17)).contains("не больше 16"));
}

#[test]
fn a_session_may_be_silent_for_ten_seconds_as_in_haproxy() {
    let of = |api: &str| from_yaml(&format!("{api}sites:\n  a.com:\n    to: a:1\n"), "t.yaml").unwrap().api;
    assert_eq!(of("").session_timeout, Duration::from_secs(10));
    assert_eq!(of("api: { session_timeout: 2m }\n").session_timeout, Duration::from_secs(120));
    assert_eq!(of("api: { session_timeout: 1h }\n").token, None);
}
