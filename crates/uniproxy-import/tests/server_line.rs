//! One `server` line on its own, as `add server` has it.

use std::time::Duration;

use uniproxy_config::model::{ServerCookie, Address, CheckKind, ProxyProtocol, Sni};
use uniproxy_import::{Around, SERVER_KEYWORDS, ServerLine, server_line};

const HTTP: Around = Around { http: true, cookies: false, http_checks: false, fastcgi: false, fullconn: None };

fn read(around: Around, line: &str) -> Result<ServerLine, String> {
    let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    server_line(around, "s1", &words, None)
}

fn refused(around: Around, line: &str) -> String {
    read(around, line).err().unwrap_or_else(|| panic!("taken: {line}"))
}

#[test]
fn a_line_says_all_of_one_server() {
    let line = "10.0.0.1:443 weight 7 maxconn 50 backup slowstart 30s send-proxy-v2 ssl verify none sni str(a.example) \
                check inter 3s rise 4 fall 5 port 8080";
    let s = read(HTTP, line).unwrap();
    let b = &s.backend;
    assert_eq!((b.name.as_deref(), &b.addr), (Some("s1"), &Address::Ip("10.0.0.1:443".parse().unwrap())));
    assert_eq!((b.weight, b.max_connections, b.backup, b.tls), (7, Some(50), true, true));
    assert_eq!((b.slowstart, b.send_proxy), (Some(Duration::from_secs(30)), ProxyProtocol::V2));
    assert_eq!((s.tls.verify, s.tls.sni), (false, Some(Sni::Name("a.example".into()))));
    let h = &s.health;
    assert_eq!((h.enabled, h.every, h.rise, h.fall, h.port), (true, Duration::from_secs(3), 4, 5, Some(8080)));
    assert_eq!(s.track, None);
    assert_eq!(s.warnings.len(), 1, "that nothing is verified: {:?}", s.warnings);
}

#[test]
fn a_line_says_how_connections_are_kept() {
    let b = read(HTTP, "10.0.0.1:80 maxconn 5 strict-maxconn proto h2 idle-ping 30s pool-conn-name req.hdr(x-user)").unwrap().backend;
    assert_eq!((b.strict_max_connections, b.idle_ping, b.pool_name.as_deref()), (true, Some(Duration::from_secs(30)), Some("%[req.hdr(x-user)]")));

    // What would do nothing is left out, and that is said. In HAProxy no request would get through with
    // the first of them.
    for (words, what) in [("strict-maxconn", "strict-maxconn"), ("idle-ping 30s", "idle-ping")] {
        let s = read(HTTP, &format!("10.0.0.1:80 {words}")).unwrap();
        assert_eq!((s.backend.strict_max_connections, s.backend.idle_ping), (false, None));
        assert!(s.warnings.iter().any(|w| w.contains(what)), "{:?}", s.warnings);
    }
    let s = read(HTTP, "10.0.0.1:80 proto h2 idle-ping 0").unwrap();
    assert_eq!((s.backend.idle_ping, s.warnings), (None, vec![]));
    assert!(refused(HTTP, "10.0.0.1:80 pool-conn-name nonsense(1)").contains("pool-conn-name"));
}

#[test]
fn without_check_nothing_is_checked() {
    for around in [HTTP, Around::default()] {
        let s = read(around, "10.0.0.1:80").unwrap();
        assert!(!s.health.enabled);
        assert_eq!(s.warnings, Vec::<String>::new());
    }
}

#[test]
fn what_a_line_means_depends_on_its_backend() {
    let cookies = Around { cookies: true, ..HTTP };
    let s = read(cookies, "10.0.0.1:80 cookie abc").unwrap();
    assert_eq!((s.backend.cookie.clone(), s.warnings.len()), (ServerCookie::Named("abc".into()), 0));
    assert_eq!(read(HTTP, "10.0.0.1:80 cookie abc").unwrap().warnings.len(), 1, "there are no cookies");

    let checks = Around { http_checks: true, ..HTTP };
    assert_eq!(read(checks, "10.0.0.1:80 check check-proto h2").unwrap().health.kind, CheckKind::Http);
    let fullconn = Around { fullconn: Some(100), ..HTTP };
    assert_eq!(read(fullconn, "10.0.0.1:80 minconn 5 maxconn 10").unwrap().backend.minconn, Some(5));
    let fastcgi = Around { fastcgi: true, ..HTTP };
    assert!(read(fastcgi, "10.0.0.1:9000 proto fcgi").is_ok());
    refused(HTTP, "10.0.0.1:9000 proto fcgi");
}

#[test]
fn whom_it_tracks_is_left_to_the_caller() {
    let of = |line| read(HTTP, line).unwrap().track.unwrap();
    assert_eq!(of("10.0.0.1:80 track app/s0 weight 3"), (Some("app".to_owned()), "s0".to_owned()));
    assert_eq!(of("10.0.0.1:80 track s0"), (None, "s0".to_owned()));
    assert_eq!(read(Around { cookies: true, ..HTTP }, "10.0.0.1:80 cookie track").unwrap().track, None, "a value is no keyword");
    assert!(refused(HTTP, "10.0.0.1:80 track s0 check").contains("'track' excludes 'check'"));
}

#[test]
fn what_is_wrong_is_said() {
    assert!(refused(HTTP, "").contains("expects <name> and <addr>"));
    assert!(refused(HTTP, "10.0.0.1:80 resolvers dns").contains("unknown keyword \"resolvers\""));
    assert!(refused(HTTP, "10.0.0.1:80 weight").contains("'weight' expects a value"));
    assert!(refused(HTTP, "10.0.0.1:80 weight much").contains("much"));
    assert!(server_line(HTTP, "a b", &["10.0.0.1:80".into()], None).unwrap_err().contains("not permitted"));
}

/// The words are data: none of them can end the line, or say another one.
#[test]
fn words_do_not_break_out_of_the_line() {
    for word in ["10.0.0.1:80\nserver s2 10.0.0.2:80", "10.0.0.1:80\r", "\u{0}"] {
        assert!(server_line(HTTP, "s1", &[word.to_owned()], None).unwrap_err().contains("control character"), "{word:?}");
    }
    for cookie in ["a'b", "a\"b", "a#b", "${HOME}", "a\\'b", "'", "a b"] {
        let words = ["10.0.0.1:80", "cookie", cookie, "weight", "9"].map(str::to_owned);
        // Whether such a cookie is one is the reader's to say; the word after it must stay.
        match server_line(Around { cookies: true, ..HTTP }, "s1", &words, None) {
            Ok(s) => assert_eq!((s.backend.cookie.clone(), s.backend.weight), (ServerCookie::Named(cookie.into()), 9)),
            Err(why) => assert!(why.contains("cookie"), "{cookie:?}: {why}"),
        }
    }
}

/// A keyword of the list is one that the importer reads and that does something.
#[test]
fn every_keyword_of_the_list_works() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(dir.join("server-line-ca.pem"), "").unwrap();
    let around = Around { http: true, cookies: true, http_checks: true, fastcgi: false, fullconn: Some(100) };
    for (keyword, values) in SERVER_KEYWORDS {
        let options = match *keyword {
            "addr" | "agent-addr" => format!("check agent-check agent-port 1 {keyword} 10.0.0.9"),
            "agent-check" | "agent-port" => "agent-check agent-port 1 check".into(),
            "agent-inter" => "check agent-check agent-port 1 agent-inter 2s".into(),
            "agent-send" => "check agent-check agent-port 1 agent-send x".into(),
            "alpn" => "ssl verify none alpn h2".into(),
            "ca-file" => "ssl verify required ca-file server-line-ca.pem".into(),
            "check-proto" => "check check-proto h2".into(),
            "check-sni" => "check check-ssl verify none check-sni a.example".into(),
            "check-ssl" => "check check-ssl verify none".into(),
            "check-send-proxy" => "check check-send-proxy".into(),
            "ciphers" => "ssl verify none ciphers ECDHE+AESGCM".into(),
            "ciphersuites" => "ssl verify none ciphersuites TLS_AES_128_GCM_SHA256".into(),
            "crl-file" => "ssl verify required ca-file server-line-ca.pem crl-file server-line-ca.pem".into(),
            "crt" => "ssl verify none crt server-line-ca.pem".into(),
            "curves" => "ssl verify none curves X25519".into(),
            "force-tlsv12" | "force-tlsv13" | "no-tlsv12" | "no-tlsv13" | "tls-tickets" | "no-tls-tickets" => {
                format!("ssl verify none {keyword}")
            }
            "ssl-min-ver" | "ssl-max-ver" => format!("ssl verify none {keyword} TLSv1.3"),
            "cookie" => "cookie x".into(),
            "downinter" | "fastinter" | "inter" => format!("check {keyword} 1s"),
            "fall" | "rise" | "port" => format!("check {keyword} 3"),
            "init-state" => "check init-state down".into(),
            "observe" => "check observe layer4".into(),
            "error-limit" => "check observe layer4 error-limit 5".into(),
            "on-error" => "check observe layer4 on-error mark-down".into(),
            "on-marked-down" => "on-marked-down shutdown-sessions".into(),
            "on-marked-up" => "on-marked-up shutdown-backup-sessions".into(),
            "minconn" => "minconn 5 maxconn 10".into(),
            "pool-conn-name" => "pool-conn-name src".into(),
            "proto" => "proto h2".into(),
            "proxy-v2-options" => "send-proxy-v2 proxy-v2-options ssl".into(),
            "slowstart" => "slowstart 5s".into(),
            "sni" => "ssl verify none sni str(a.example)".into(),
            "ssl" | "ssl-reuse" | "no-ssl-reuse" | "verify" => format!("ssl {} verify none", if keyword.contains("reuse") { *keyword } else { "" }),
            "verifyhost" => "ssl verify required ca-file server-line-ca.pem verifyhost a.example".into(),
            "source" => "source 10.0.0.5".into(),
            "track" => "track s0".into(),
            other if *values == 0 => other.into(),
            other => format!("{other} 3"),
        };
        assert!(options.split_whitespace().any(|w| w == *keyword), "{keyword} is not in {options:?}");
        let words: Vec<String> = std::iter::once("10.0.0.1:80").chain(options.split_whitespace()).map(str::to_owned).collect();
        if let Err(why) = server_line(around, "s1", &words, Some(&dir)) {
            panic!("{options}: {why}");
        }
    }
}

/// `source` takes the words after it that are its own.
#[test]
fn a_server_may_be_reached_in_its_own_way() {
    use uniproxy_config::model::{ServerSocket, Source, Transparent};
    let s = read(HTTP, "10.0.0.1:80 source 10.0.0.5:1000-2000 usesrc clientip interface eth1 tfo weight 3").unwrap();
    let want = ServerSocket {
        source: Some(Source { addr: "10.0.0.5:0".parse().unwrap(), ports: Some((1000, 2000)) }),
        transparent: Some(Transparent::ClientIp),
        interface: Some("eth1".into()),
        tfo: true,
        ..ServerSocket::default()
    };
    assert_eq!((s.socket, s.backend.weight), (want, 3));
    // Any address, though the backend may name one.
    assert!(read(HTTP, "10.0.0.1:80 source 0.0.0.0").unwrap().socket.source.is_some());
    // As in HAProxy, not at run time.
    assert!(refused(HTTP, "10.0.0.1:80 tcp-ut 5s").contains("tcp-ut"));
}

/// `redir` is of the configuration only, as in HAProxy, and of HTTP.
#[test]
fn redir_is_carried_to_an_http_route() {
    use crate::common::{fail, ok, only_proxy};
    let http = |line: &str| format!("listen web\n    mode http\n    bind :8080\n    acl a hdr(host) -i a.example.com\n    use_backend app if a\nbackend app\n    mode http\n    {line}\n");
    let (cfg, _) = ok(&http("server s1 10.0.0.1:80 redir http://img1.example.com check"));
    assert_eq!(only_proxy(&cfg, "a.example.com").backends[0].redirect.as_deref(), Some("http://img1.example.com"));
    assert!(fail(&http("server s1 10.0.0.1:80 redir /img")).iter().any(|d| d.message.contains("полный адрес")));
    let (cfg, told) = ok("listen db\n    mode tcp\n    bind :5432\n    server a 10.0.0.1:5432 redir http://img1.example.com\n");
    assert_eq!(cfg.tcp[0].pool.backends[0].redirect, None);
    assert!(told.iter().any(|d| d.message.contains("redir в TCP")), "{told:?}");
}

/// Without a directory nothing is read from disk, whatever the line names: what is there and what is not gives the same answer.
#[test]
fn a_line_without_a_directory_opens_no_file() {
    let there = std::env::current_exe().unwrap().display().to_string();
    for reading in ["str(a),map(FILE)", "src,mmdb(FILE,city)", "src,map_ip(FILE)", "str(a),jwt_verify(RS256,FILE)"] {
        for line in ["10.0.0.1:443 ssl sni WHAT", "10.0.0.1:80 pool-conn-name WHAT"] {
            let told = |file: &str| read(HTTP, &line.replace("WHAT", &reading.replace("FILE", file))).unwrap_err().replace(file, "FILE");
            let answer = told(&there);
            assert!(answer.contains("not allowed here"), "{line}, {reading}: {answer}");
            assert_eq!(answer, told("/there/is/none"), "{line}, {reading}");
        }
    }
}
