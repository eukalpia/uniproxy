//! What rules and the log can ask of the proxy: names, limits, counters, and how the request has
//! gone so far (configuration.txt 7.3.2, 7.3.3 and 7.3.6).

use std::net::SocketAddr;

use crate::support;

use support::*;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// What `x-seen` has in the answer to `GET /`, from a proxy with `sites`.
fn seen(sites: String) -> String {
    rt::block_on(async move {
        let p = proxy(&sites, HttpOptions::default());
        client(move || one(p, GET).unwrap().header("x-seen").expect("x-seen").to_owned()).await
    })
}

/// An address where nothing listens: the system gives port 1 to nobody, not to a test that runs at
/// the same time either.
fn nobody() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

/// Why the configuration is refused.
fn refused(sites: &str) -> String {
    let config = uniproxy_config::from_yaml(sites, "t.yaml").unwrap();
    let address = |a: &uniproxy_config::model::Address| match a {
        uniproxy_config::model::Address::Ip(ip) => Ok(*ip),
        other => Err(format!("{other:?}")),
    };
    match HttpService::build(&config, HttpOptions::default(), address) {
        Ok(_) => panic!("accepted: {sites}"),
        Err(e) => e,
    }
}

#[test]
fn rules_know_the_names_and_the_limits_of_their_route() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let rule = "%[fe_name] %[fe_id] %[be_name] %[be_id] %[be_connect_timeout] %[be_queue_timeout] %[be_server_timeout] \
                %[be_tunnel_timeout] %[be_max_retries] %[http_first_req] %[fs.id]";
    let got = seen(format!(
        "sites:\n  a.test:\n    routes:\n      - {{ path: /no, to: [\"{b}\"] }}\n      - to: [\"{b}\"]\n        retries: 2\n        \
         timeouts: {{ connect: 1s, queue: 2s, request: 3s, idle: 4s, tunnel: 5s }}\n        http_response:\n          - 'set-header x-seen \"{rule}\"'\n"
    ));
    assert_eq!(got, "http 1 a.test_2 4 1000 2000 3000 5000 2 1 1");
}

/// The numbers themselves are the system's. What it does not tell is empty.
#[test]
fn rules_know_the_way_to_the_client_and_to_the_server() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let rule = "%[fc_rtt(us)]/%[fc_rttvar(us)]/%[bc_rtt(us)]/%[bc_rttvar(us)]/%[var(txn.early)]/%[fc_lost]/%[fc_retrans]/%[fc_saved_syn,hex]";
    let got = seen(format!(
        "sites:\n  a.test:\n    to: [\"{b}\"]\n    http_request:\n      - 'set-var(txn.early) fc_rtt(us)'\n    http_response:\n      \
         - 'set-header x-seen \"{rule}\"'\n"
    ));
    let words: Vec<&str> = got.split('/').collect();
    for time in &words[..5] {
        assert!(time.parse::<u32>().is_ok_and(|us| us < 10_000_000), "{got}");
    }
    let none_lost = if cfg!(target_os = "linux") { "0" } else { "" };
    assert_eq!(words[5..], [none_lost, none_lost, ""], "{got}");
}

#[test]
fn a_rule_sees_the_limits_as_the_rules_before_it_left_them() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let got = seen(format!(
        "sites:\n  a.test:\n    to: [\"{b}\"]\n    timeouts: {{ connect: 1s, request: 3s }}\n    http_request:\n      \
         - set-timeout server 7s\n      - set-retries 5\n      - 'set-var(txn.then) cur_server_timeout'\n    http_response:\n      \
         - 'set-header x-seen \"%[var(txn.then)] %[cur_server_timeout] %[be_server_timeout] %[cur_max_retries] %[cur_connect_timeout]\"'\n"
    ));
    assert_eq!(got, "7000 7000 3000 5 1000");
}

#[test]
fn the_tarpit_of_the_site_and_that_of_the_request() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let got = seen(format!(
        "sites:\n  a.test:\n    timeouts: {{ tarpit: 9s }}\n    http_request:\n      - set-timeout tarpit 8s\n      \
         - 'set-var(txn.then) cur_tarpit_timeout'\n    routes:\n      - to: [\"{b}\"]\n        timeouts: {{ tarpit: 7s }}\n        http_response:\n          \
         - 'set-header x-seen \"%[fe_tarpit_timeout] %[be_tarpit_timeout] %[var(txn.then)]\"'\n"
    ));
    assert_eq!(got, "9000 7000 8000");
}

#[test]
fn the_rates_are_those_of_the_last_second() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let rule = format!("%[fe_req_rate] %[fe_sess_rate] %[be_sess_rate] %[srv_sess_rate({b})] %[fe_req_rate(https)] %[act_conn] %[thread]");
    let sites = format!("sites:\n  a.test:\n    to: [\"{b}\"]\n    http_response:\n      - 'set-header x-seen \"{rule}\"'\n");
    let got = rt::block_on(async move {
        let p = proxy(&sites, HttpOptions::default());
        client(move || {
            let mut last = String::new();
            for _ in 0..20 {
                last = one(p, GET).unwrap().header("x-seen").unwrap();
            }
            last
        })
        .await
    });
    let n: Vec<u64> = got.split(' ').map(|w| w.parse().unwrap()).collect();
    // 19 requests are over, and all 20 connections have been made; a slow machine sees less.
    assert!((1..=19).contains(&n[0]) && (1..=20).contains(&n[1]) && n[2] == n[0] && n[3] == n[0], "{got}");
    assert_eq!(n[4..], [0, 1, 0], "{got}");
}

#[test]
fn rules_count_the_servers_of_any_backend_by_its_name() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let gone = nobody();
    let rule = format!(
        "%[nbsrv] %[nbsrv(other)] %[nbsrv(b.test_2)] %[srv_is_up(other/{gone})] %[srv_iweight(other/app)] %[srv_conn({b})] \
         %[be_conn(a.test)] %[fe_conn] %[fe_conn(https)] %[srv_queue({b})]"
    );
    let got = seen(format!(
        "sites:\n  a.test:\n    to: [\"{b}\"]\n    http_response:\n      - 'set-header x-seen \"{rule}\"'\n  \
         b.test:\n    routes:\n      - {{ path: /x, name: other, to: [\"{gone}\", {{ addr: \"127.0.0.1:2\", name: app, weight: 9 }}] }}\n      - {{ redirect: {{ to: \"https://c.test\" }} }}\n"
    ));
    // A route that redirects has no servers to count.
    assert_eq!(got, "1 2  1 9 1 1 1 0 0");
}

/// `nbsrv` as a converter: the name of the backend is a value of the request.
#[test]
fn the_nbsrv_converter_counts_the_backend_a_request_names() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let rest = format!(
        "sites:\n  a.test:\n    to: [\"{b}\"]\n    http_response:\n      - 'set-header x-seen \"<%[req.hdr(x-be),nbsrv]>\"'\n  \
         b.test:\n    to: [\"{b}\", \"127.0.0.1:2\"]\n"
    );
    let got = rt::block_on(async move {
        let p = proxy(&rest, HttpOptions::default());
        client(move || {
            ["a.test", "b.test", "c.test"].map(|name| {
                one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Be: {name}\r\n\r\n").as_bytes()).unwrap().header("x-seen").unwrap()
            })
        })
        .await
    });
    assert_eq!(got, ["<1>", "<2>", "<>"], "no such backend, no value");
}

#[test]
fn dst_conn_counts_the_connections_that_are_open_with_the_one_that_asks() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let sites = format!("sites:\n  a.test:\n    to: [\"{b}\"]\n    http_response:\n      - 'set-header x-seen \"%[dst_conn]\"'\n");
    let got = rt::block_on(async move {
        let p = proxy(&sites, HttpOptions::default());
        client(move || {
            let idle = std::net::TcpStream::connect(p).unwrap();
            let with_it = one(p, GET).unwrap().header("x-seen").unwrap().to_owned();
            drop(idle);
            with_it
        })
        .await
    });
    assert_eq!(got, "2");
}

#[test]
fn a_name_that_nothing_has_is_an_error_when_the_configuration_is_loaded() {
    let with = |cond: &str| refused(&format!("sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    http_request:\n      - 'deny if {{ {cond} }}'\n"));
    for (cond, says) in [
        ("nbsrv(b.test) lt 1", "there is no backend 'b.test'"),
        ("srv_conn(a.test/127.0.0.1:2) gt 1", "there is no server 'a.test/127.0.0.1:2'"),
        ("srv_is_up(127.0.0.1:1_2)", "there is no server '127.0.0.1:1_2'"),
        ("fe_conn(ftp) gt 1", "there is no frontend 'ftp'"),
    ] {
        let e = with(cond);
        assert!(e.contains(says) && e.contains("t.yaml:5"), "{cond}: {e}");
    }
    let twice = "sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n  b.test:\n    routes:\n      - { name: a.test, to: [\"127.0.0.1:1\"] }\n";
    assert!(refused(twice).contains("two routes go by the name \"a.test\""));
}

#[test]
fn the_log_knows_how_a_request_went() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let gone = nobody();
    let format = "%[txn.status] %[server_status] %[res.ver] %[capture.res.ver] %[txn.conn_retries] %[txn.redispatched] %[txn.sess_term_state] %rc";
    let rest = format!("    to: [\"{gone}\", \"{b}\"]\n    balance: first\n    retries: 3\n    health: off\n    http_response:\n      - set-status 201\n");
    let line = log_lines(format, &rest, 1, |p| assert_eq!(one(p, GET).unwrap().status, 201));
    let words: Vec<&str> = line[0].split(' ').collect();
    assert_eq!(words[..4], ["201", "200", "1.1", "HTTP/1.1"], "{line:?}");
    let retries: u32 = words[4].parse().unwrap();
    assert!(retries >= 1, "{line:?}");
    assert_eq!(words[5..], ["1", "--", &format!("+{retries}")], "{line:?}");
}

#[test]
fn bytes_are_counted_on_both_sides() {
    // The body goes to the client without the framing and the fields between the two.
    let answer = b"HTTP/1.1 200 OK\r\nx-of-the-server: 1\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let format = "%[req.bytes_in] %[req.bytes_out] %[res.bytes_in] %[res.bytes_out] %[bytes_in] %[bytes_out]";
    let b = answering(answer);
    let rest = format!("    to: [\"{}\"]\n    http_request:\n      - set-header x-more 0123456789\n", b);
    let post = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\r\nbody";
    let line = log_lines(format, &rest, 1, move |p| assert_eq!(one(p, post).unwrap().body, b"hello"));
    let n: Vec<usize> = line[0].split(' ').map(|w| w.parse().unwrap()).collect();
    assert_eq!((n[0], n[2]), (post.len(), answer.len()), "{line:?}");
    assert!(n[1] > n[0], "the proxy adds fields: {line:?}");
    assert_eq!((n[4], n[5]), (n[0], n[2]), "{line:?}");
}

#[test]
fn a_page_of_the_proxy_says_why_it_is_sent() {
    let gone = nobody();
    let got = seen(format!(
        "sites:\n  a.test:\n    to: [\"{gone}\"]\n    health: off\n    retries: 0\n    http_after_response:\n      \
         - 'set-header x-seen \"%[txn.sess_term_state] %[txn.status] %[be_name]\"'\n"
    ));
    assert_eq!(got, "SC 503 a.test");
    let got = seen(format!(
        "sites:\n  a.test:\n    to: [\"{gone}\"]\n    http_request:\n      - deny deny_status 429\n    http_after_response:\n      \
         - 'set-header x-seen \"%[txn.sess_term_state] %[txn.status] %[last_rule_file]:%[last_rule_line]\"'\n"
    ));
    assert_eq!(got, "PR 429 test.yaml:5");
}

#[test]
fn the_log_names_the_last_rule_and_the_cache() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let rest = format!("    to: [\"{b}\"]\n    http_request:\n      - allow if {{ path / }}\n      - deny\n");
    let line = log_lines("%[last_rule_file]:%[last_rule_line] %[last_entity] %[res.cache_hit]", &rest, 1, |p| assert_eq!(one(p, GET).unwrap().status, 200));
    assert_eq!(line, ["test.yaml:7 test.yaml:7 0"]);
    let line = log_lines("%[last_entity]", &rest, 1, |p| assert_eq!(one(p, GET).unwrap().status, 200));
    assert_eq!(line, ["test.yaml:7"], "asked for alone");

    let b = answering(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncache-control: max-age=60\r\n\r\nok");
    let rest = format!("    to: [\"{}\"]\n    cache: {{ size: 1m }}\n", b);
    let lines = log_lines("%[fs.id] %[http_first_req] %[res.cache_hit] '%[res.cache_name]'", &rest, 2, |p| {
        let (mut c, mut buf) = (connect(p), Vec::new());
        for _ in 0..2 {
            std::io::Write::write_all(&mut c, GET).unwrap();
            assert_eq!(read_resp(&mut c, &mut buf, false).unwrap().body, b"ok");
        }
    });
    assert_eq!(lines, ["1 1 0 '-'", "2 0 1 'a.test'"]);
}

#[test]
fn the_log_says_how_a_response_was_compressed() {
    let body = "compress me ".repeat(500);
    let b = answering(format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{body}", body.len()).as_bytes());
    let rest = format!("    to: [\"{}\"]\n    compress: on\n", b);
    let lines = log_lines("%[res.comp] '%[res.comp_algo]'", &rest, 2, |p| {
        one(p, GET).unwrap();
        one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nAccept-Encoding: gzip\r\n\r\n").unwrap();
    });
    assert_eq!(lines, ["0 '-'", "1 'gzip'"]);
}

/// A log line of a request over HTTP/2, to a server that speaks it as well.
fn h2_line(format: &str, script: impl Fn(&mut h2s::H2Conn, Option<&uniproxy_h2conn::Event>) + 'static, talk: impl FnOnce(&mut h2c::Client) + Send + 'static) -> String {
    let format = format.to_owned();
    rt::block_on(async move {
        let b = h2s::h2_backend(script);
        let rest = format!("    to: [{{ addr: \"{}\", http2: true }}]\n    health: off\n    retries: 0\n", b.addr);
        let mut lines = log_lines_with(&format, &rest, 1, async move |svc, log| {
            let p = front(&svc, Some(log));
            client(move || talk(&mut h2c::Client::connect(p))).await;
        })
        .await;
        lines.remove(0)
    })
}

/// `RST_STREAM` of one side is the business of that side only.
#[test]
fn the_log_tells_who_broke_off_a_stream_and_with_which_code() {
    use uniproxy_h2conn::{ErrorCode, Event};
    let format = "%[fs.aborted] '%[fs.rst_code]' %[bs.aborted] '%[bs.rst_code]' %[fs.id] %[bs.id]";
    let line = h2_line(
        format,
        |c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.h2.send_reset(*stream, ErrorCode::INTERNAL_ERROR).unwrap();
            }
        },
        |c| {
            let id = c.send("GET", "a.test", "/", &[], None);
            assert_eq!(c.read(id).status, 502);
        },
    );
    assert_eq!(line, "0 '-' 1 '2' 1 1");

    let line = h2_line(
        format,
        |c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.head(*stream, &[(":status", "200")], false);
                c.body(*stream, b"first", None);
            }
        },
        |c| {
            let id = c.send("GET", "a.test", "/", &[], None);
            assert_eq!(c.read_part(id, 5), b"first");
            c.reset(id);
            std::thread::sleep(std::time::Duration::from_millis(50));
        },
    );
    assert_eq!(line, "1 '8' 0 '-' 1 1");
}

/// Over HTTP/1 there is no code, and the number is that of the request on its connection.
#[test]
fn the_stream_of_an_http1_server_is_the_number_of_its_request() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let lines = log_lines("%[bs.id] %[bs.aborted] '%[bs.rst_code]' %[fs.aborted]", &format!("    to: [\"{b}\"]\n"), 2, |p| {
        let (mut c, mut buf) = (connect(p), Vec::new());
        for _ in 0..2 {
            std::io::Write::write_all(&mut c, GET).unwrap();
            assert_eq!(read_resp(&mut c, &mut buf, false).unwrap().status, 200);
        }
    });
    assert_eq!(lines, ["1 0 '-' 0", "2 0 '-' 0"]);
}

/// The rule that waited is named when nothing came of it, and not when it got what it waited for.
#[test]
fn the_log_names_the_rule_that_waited_in_vain() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let rest = format!("    to: [\"{b}\"]\n    http_request:\n      - set-header x-a 1\n      - wait-for-body time 100ms at-least 4\n");
    let lines = log_lines("%[status] '%[waiting_entity]'", &rest, 2, |p| {
        let post = |body: &str| format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\r\n{body}");
        assert_eq!(one(p, post("body").as_bytes()).unwrap().status, 200);
        assert_eq!(one(p, post("bo").as_bytes()).unwrap().status, 408);
    });
    assert_eq!(lines, ["200 '-'", "408 'test.yaml:8'"]);

    // Without such a rule it is the body that the proxy waits for on behalf of them all.
    let rest = format!("    to: [\"{b}\"]\n    http_request:\n      - deny if {{ req.body -m sub bad }}\nlimits: {{ header_timeout: 100ms }}\n");
    let lines = log_lines("%[status] '%[waiting_entity]'", &rest, 1, |p| {
        assert_eq!(one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\r\nbo").unwrap().status, 408);
    });
    assert_eq!(lines, ["408 'http-buffer-request'"]);
}

/// Compressing a large answer is work, and it is counted for the request that wanted it only.
#[test]
fn the_log_says_what_a_request_has_cost() {
    let body = "some text to compress ".repeat(20_000);
    let b = answering(format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{body}", body.len()).as_bytes());
    let format = "%[cpu_calls] %[cpu_ns_tot] %[cpu_ns_avg] %[lat_ns_tot] %[lat_ns_avg]";
    let rest = format!("    to: [\"{b}\"]\n    compress: on\n    http_request:\n      - deny if {{ path /no }}\n");
    let lines = log_lines_of(format, &rest, 2, async |svc, log| {
        uniproxy_core::greeting::keep_what_rules_read();
        let p = front(&svc, Some(log));
        client(move || {
            let (mut c, mut buf) = (connect(p), Vec::new());
            let ask = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nAccept-Encoding: gzip\r\n\r\n");
            for (path, status) in [("/", 200), ("/no", 403)] {
                std::io::Write::write_all(&mut c, ask(path).as_bytes()).unwrap();
                assert_eq!(read_resp(&mut c, &mut buf, false).unwrap().status, status);
            }
        })
        .await
    });
    let numbers = |line: &str| line.split(' ').map(|w| w.parse::<u64>().unwrap()).collect::<Vec<_>>();
    // (The lines are sorted; the one with more calls is the first request.)
    let (mut large, mut small) = (numbers(&lines[0]), numbers(&lines[1]));
    if large[1] < small[1] {
        std::mem::swap(&mut large, &mut small);
    }
    assert!(large[0] > small[0] && small[0] >= 1, "{lines:?}");
    assert!(large[1] > 2 * small[1] && small[1] > 0, "the second request does not pay for the first: {lines:?}");
    for n in [large, small] {
        // (The clock goes on between the words of the line.)
        assert!(n[2] >= n[1] / n[0] && n[2] < 2 * n[1] / n[0] && n[4] == n[3] / n[0], "{lines:?}");
    }
}
