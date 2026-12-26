//! Global options, the log, and directives that change little.

use uniproxy_config::model::MaxBody;

use crate::support::*;

fn global(lines: &str) -> String {
    format!("{{\n{lines}\n}}\n:80 {{\n\trespond a\n}}\n")
}

#[test]
fn options_with_a_counterpart() {
    let text = yaml(&global("\thttp_port 8080\n\tgrace_period 10s\n\tservers {\n\t\ttimeouts {\n\t\t\tread_header 5s\n\t\t\tidle 2m\n\t\t}\n\t\tmax_header_size 64KiB\n\t\ttrusted_proxies static private_ranges 1.2.3.4\n\t}"));
    for part in ["header_timeout: \"5s\"", "keepalive_timeout: \"2m\"", "max_header: 64k", "hard_stop_after: \"10s\"", "\"1.2.3.4\"", "\"10.0.0.0/8\"", "\"127.0.0.0/8\""] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    let text = yaml("{\n\tservers {\n\t\tprotocols h1\n\t}\n}\na.test {\n\trespond a\n}\n");
    assert!(text.contains("http2: {enabled: false}") && !text.contains("http3"), "{text}");
}

#[test]
fn the_proxy_protocol_is_believed_of_those_who_are_named() {
    let text = yaml(&global("\tservers {\n\t\tlistener_wrappers {\n\t\t\tproxy_protocol {\n\t\t\t\tallow 10.0.0.0/8\n\t\t\t}\n\t\t\ttls\n\t\t}\n\t}"));
    assert!(text.contains("proxy_protocol: {from: [\"10.0.0.0/8\"]}"), "{text}");
    refused(&global("\tservers :443 {\n\t\ttrusted_proxies static 0.0.0.0/0\n\t}"), 3, "для одного адреса");
    refused(&global("\tservers {\n\t\ttrusted_proxies cloudflare\n\t}"), 3, "static");
}

#[test]
fn options_without_one() {
    let (_, said, _) = ok(&global("\tadmin off\n\tpersist_config off\n\tskip_install_trust"));
    assert!(said.is_empty(), "{said:?}");
    warned(&global("\tdebug"), 2, "debug");
    warned(&global("\tstorage file_system /data"), 2, "tls.storage");
    warned(&global("\tadmin :2019"), 2, "listen.admin");
    refused(&global("\tacme_dns cloudflare x"), 2, "acme_dns");
    refused(&global("\tacme_eab {\n\t\tkey_id a\n\t}"), 2, "acme_eab");
}

#[test]
fn nothing_is_logged_that_nobody_has_asked_for() {
    assert!(yaml(&site("\trespond a")).contains("log: {access: off}"));
    let text = yaml("http://a.test {\n\tlog {\n\t\toutput file /var/log/a.log\n\t}\n\trespond a\n}\nhttp://b.test {\n\trespond b\n}\n");
    assert!(text.contains("log: {access: \"/var/log/a.log\", format: json}\n"), "{text}");
    assert_eq!(text.matches("    log: off").count(), 1, "{text}");
    assert!(yaml(&site("\tlog\n\trespond a")).contains("log: {access: stderr, format: json}"));
}

#[test]
fn logs_of_other_kinds() {
    let two = "http://a.test {\n\tlog {\n\t\toutput file /a.log\n\t}\n\trespond a\n}\nhttp://b.test {\n\tlog {\n\t\toutput file /b.log\n\t}\n\trespond b\n}\n";
    warned(two, 7, "/b.log");
    let text = yaml(&site("\tlog {\n\t\toutput net udp/10.0.0.1:514\n\t}\n\trespond a"));
    assert!(text.contains("targets: [\"udp@10.0.0.1:514 local0 info\"]"), "{text}");
    assert!(yaml(&site("\tlog {\n\t\toutput stdout\n\t\tformat console\n\t\tlevel ERROR\n\t}\n\trespond a")).contains("dontlog_normal: true"));
    refused(&site("\tlog {\n\t\toutput kafka\n\t}\n\trespond a"), 3, "kafka");
}

/// A filter hides something about people: what it hides in Caddy is not in the log of UniProxy either.
#[test]
fn what_a_filter_hides_stays_hidden() {
    let of = |field: &str| yaml(&site(&format!("\tlog {{\n\t\toutput stdout\n\t\tformat filter {{\n\t\t\twrap json\n\t\t\tfields {{\n\t\t\t\t{field}\n\t\t\t}}\n\t\t}}\n\t}}\n\trespond a")));
    assert!(of("request>remote_ip ip_mask 16 32").contains("%(client)[src,ipmask(16,32)]"));
    assert!(!of("request>remote_ip delete").contains("%(client)"));
    let text = of("request>uri query {\n\t\t\t\t\tdelete token\n\t\t\t\t}");
    assert!(text.contains("%(path)HPO") && !text.contains("%(path)HU"), "{text}");
    assert!(of("request>headers>Authorization delete").contains("format: json"));
}

#[test]
fn requests_that_are_not_logged_and_fields_that_are_added() {
    let text = yaml(&site("\tlog {\n\t\toutput stdout\n\t}\n\tlog_skip /health\n\tskip_log /ready\n\tlog_append user {header.X-User}\n\trespond a"));
    assert_eq!(text.matches("set-log-level silent if").count(), 2, "{text}");
    assert!(text.contains("fields: {\"user\": \"%[var(txn.log"), "{text}");
}

#[test]
fn compression_is_one_for_a_site() {
    let (cfg, _, text) = ok(&site("\tencode {\n\t\tgzip 6\n\t\tminimum_length 256\n\t\tmatch {\n\t\t\theader Content-Type text/*\n\t\t}\n\t}\n\treverse_proxy a:1"));
    let c = cfg.sites[0].compress.clone().unwrap();
    assert_eq!((c.min_size.0, c.level, c.types), (256, Some(6), vec!["text/*".to_owned()]), "{text}");
    warned(&site("\tencode zstd gzip\n\treverse_proxy a:1"), 2, "zstd");
    warned(&site("\thandle /a/* {\n\t\tencode gzip\n\t\treverse_proxy a:1\n\t}\n\treverse_proxy b:1"), 1, "encode стоит не на всех путях");
    assert!(cfg.sites[0].max_body != Some(MaxBody::Off));
}

#[test]
fn values_by_a_map() {
    let p = Proxy::of(&site("\tmap {host} {who} {n} {\n\t\ta.test \"first one\" 1\n\t\t~^(.+)\\.b\\.test$ \"sub ${1}\" -\n\t\tdefault none 9\n\t}\n\trespond \"{who} {n}\""));
    assert_eq!(p.get("/").body, "first one 1");
    assert_eq!(p.ask("GET /", "Host: x.b.test\r\n").body, "sub x 9");
    assert_eq!(p.ask("GET /", "Host: c.test\r\n").body, "none 9");
    refused(&site("\tmap {path}x {a} {\n\t\tdefault 1\n\t}\n\trespond {a}"), 2, "map");
}

#[test]
fn addresses_that_are_changed() {
    let a = server("a", "200 OK", "");
    let of = |lines: &str| Proxy::of(&site(&format!("{lines}\n\treverse_proxy {a}")));
    let target = |lines: &str, path: &str| of(lines).get(path).target().to_owned();
    assert_eq!(target("\turi strip_prefix /api", "/api/x?q"), "/x?q");
    assert_eq!(target("\turi strip_prefix /api", "/api"), "/");
    assert_eq!(target("\turi strip_prefix api", "/API/x"), "/x");
    assert_eq!(target("\turi strip_prefix /api", "/other/api"), "/other/api");
    assert_eq!(target("\turi strip_suffix .php", "/a.php?x=1.php"), "/a?x=1.php");
    assert_eq!(target("\turi replace /docs/ /v1/docs/", "/docs/a?u=/docs/"), "/v1/docs/a?u=/v1/docs/");
    assert_eq!(target("\turi path_regexp /v([0-9]+)/ /$1-v/", "/v2/a?x=/v3/"), "/2-v/a?x=/v3/");
    assert_eq!(target("\turi query -token", "/a?x=1&token=s&token=t&y=2&tokens=3"), "/a?x=1&y=2&tokens=3");
    assert_eq!(target("\turi query +a b", "/a?x=1"), "/a?x=1&a=b");
    assert_eq!(target("\turi query +a b", "/a"), "/a?a=b");
    assert_eq!(target("\turi query x new", "/a?x=1&y=2"), "/a?y=2&x=new");
    assert_eq!(target("\trewrite /x* /y", "/x1?q=1"), "/y?q=1");
    assert_eq!(target("\trewrite ?a=b", "/x?q=1"), "/x?a=b");
    assert_eq!(target("\trewrite * /i?{query}&p={path}", "/x?q=1"), "/i?q=1&p=/x");
    assert_eq!(target("\trewrite * /api{uri}", "/x?q=1"), "/api/x?q=1");
    assert!(of("\tmethod POST").get("/").body.contains("\nPOST /"));
    refused(&site("\trewrite x\n\treverse_proxy a:1"), 2, "начинается с /");
    refused(&site("\turi nothing x\n\treverse_proxy a:1"), 2, "uri nothing");
}

#[test]
fn answers_with_texts() {
    let p = Proxy::of(&site("\trespond /json `{\"a\": [1, 2]}`\n\trespond /words <<END\n\t\tan if and 100% of \"it\"\n\t\t  #2 \\n\n\t\tEND 200\n\trespond /if if\n\trespond /404 404\n\trespond /who \"{method} {host} {path} {query.a} {scheme} {http.request.uri.path.1} {labels.1}\"\n\tabort /drop\n\trespond rest"));
    assert_eq!(p.get("/json").header("content-type").as_deref(), Some("application/json"));
    assert_eq!(p.get("/words").body, "an if and 100% of \"it\"\n  #2 \\n");
    assert_eq!((p.get("/if").body.as_str(), p.get("/404").status, p.get("/404").body.as_str()), ("if", 404, ""));
    assert_eq!(p.get("/who?a=b%20c").body, "GET a.test /who b c http  a");
    assert!(p.maybe("GET /drop", "").is_none());
    assert!(p.get("/").header("content-type").unwrap().starts_with("text/plain"));
    refused(&site("\trespond {nothing.at.all}"), 2, "nothing.at.all");
    refused(&site("\trespond a b c"), 2, "лишнее слово");
}

#[test]
fn directives_without_a_counterpart() {
    for (lines, what) in [("\ttemplates\n\trespond a", "ssi"), ("\tacme_server\n\trespond /a a", "acme_server"), ("\tmetrics /m\n\trespond /a a", "listen.admin"), ("\tintercept {\n\t}\n\trespond a", "intercept")] {
        refused(&site(lines), 2, what);
    }
    warned(&site("\tpush\n\trespond a"), 2, "push");
    warned(&site("\ttracing {\n\t\tspan x\n\t}\n\trespond a"), 2, "tracing");
}
