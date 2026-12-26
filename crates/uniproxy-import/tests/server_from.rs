//! `from` of server lines and named `default-server` lines.

use crate::common;
use common::*;

/// Weight and connection limit of the servers of `a.example.com`, by the end of the address.
fn servers(rest: &str) -> Vec<(char, u16, Option<u32>)> {
    let src = format!(
        "defaults base\n    mode http\n    default-server weight 50\n    default-server name big weight 200 maxconn 900\n\
         frontend web\n    mode http\n    bind :8080\n    acl a hdr(host) -i a.example.com\n    use_backend app if a\n\
         backend other from base\n    default-server maxconn 10\n    server o1 10.0.0.9:80 weight 9 id 7 guid nine\n{rest}"
    );
    let (cfg, _) = ok(&src);
    let emit = |a: &uniproxy_config::model::Address| a.to_string().trim_end_matches(":80").chars().last().unwrap();
    let of = |b: &uniproxy_config::model::Backend| (emit(&b.addr), b.weight, b.max_connections);
    only_proxy(&cfg, "a.example.com").backends.iter().map(of).collect()
}

fn errors(src: &str) -> String {
    fail(src).into_iter().map(|d| d.message).collect::<Vec<_>>().join("\n")
}

fn why(line: &str) -> String {
    let src = format!("defaults\n    mode http\nlisten web\n    bind :8080\n    server first 10.0.0.1:80\n    {line}\n");
    errors(&src)
}

#[test]
fn a_server_begins_with_the_settings_that_from_names() {
    let got = servers(
        "backend app from base\n    default-server maxconn 5\n    default-server name small maxconn 1\n    default-server name small weight 2\n\
         \x20   server s1 10.0.0.1:80\n    server s2 10.0.0.2:80 from none\n    server s3 10.0.0.3:80 from be: weight 60\n\
         \x20   server s4 10.0.0.4:80 from be:other\n    server s5 10.0.0.5:80 from srv:other/o1\n    server s6 10.0.0.6:80 from srv:small\n\
         \x20   server s7 10.0.0.7:80 from srv:s3 maxconn 7\n    server s8 10.0.0.8:80 from srv:base/big\n    server s9 10.0.0.9:80 from be:base\n",
    );
    let want = [
        ('1', 50, Some(5)),
        ('2', 1, None),
        ('3', 60, Some(5)),
        ('4', 50, Some(10)),
        ('5', 9, Some(10)),
        ('6', 2, Some(1)),
        ('7', 60, Some(7)),
        ('8', 200, Some(900)),
        ('9', 50, None),
    ];
    assert_eq!(got, want);
}

#[test]
fn a_default_server_line_can_begin_anew() {
    let got = servers("backend app from base\n    default-server from none maxconn 3\n    server s1 10.0.0.1:80\n    server-template t 1 10.0.0.2:80 from srv:base/big\n");
    assert_eq!(got, [('1', 1, Some(3)), ('2', 200, Some(900))]);
}

/// What stands below is not known yet, and what a section has inherited is not its own.
#[test]
fn a_name_that_is_not_there_is_an_error() {
    assert!(why("server s 10.0.0.2:80 from srv:nobody").contains("нет сервера"));
    assert!(why("server s 10.0.0.2:80 from be:nowhere").contains("выше нет секции"));
    assert!(why("server s 10.0.0.2:80 from srv:nowhere/first").contains("выше нет секции"));
    assert!(why("server s 10.0.0.2:80 from what").contains("нужно none"));
    assert!(why("server s 10.0.0.2:80 from").contains("нужно none"));
    assert!(why("server s 10.0.0.2:80 from none from none").contains("только один раз"));
    assert!(why("server s 10.0.0.2:80 weight 5 from none").contains("перед всеми"));
    assert!(why("default-server name first weight 5").contains("уже есть"));
    let below = "defaults\n    mode http\nlisten web\n    bind :8080\n    server s 10.0.0.1:80 from be:late\nbackend late\n    server l 10.0.0.2:80\n";
    assert!(errors(below).contains("выше нет секции"));
    let inherited = "defaults d\n    mode http\n    default-server name big weight 5\nlisten web from d\n    bind :8080\n    server s 10.0.0.1:80 from srv:big\n";
    assert!(errors(inherited).contains("нет сервера"));
}

/// Whether it is a backend or a `defaults` section that stands above.
#[test]
fn the_order_of_the_file_decides_what_can_be_named() {
    let front = "frontend web\n    mode http\n    bind :8080\n    default_backend app\n";
    let other = "backend other\n    mode http\n    default-server weight 9\n    server o 10.0.0.9:80 weight 7\n";
    let base = "defaults base\n    mode http\n    default-server from be:other maxconn 3\n";
    let (cfg, _) = ok(&format!("{front}{other}{base}backend app from base\n    server s1 10.0.0.1:80\n    server s2 10.0.0.2:80 from srv:other/o\n"));
    let got: Vec<_> = only_proxy(&cfg, "*").backends.iter().map(|b| (b.weight, b.max_connections)).collect();
    assert_eq!(got, [(9, Some(3)), (7, None)]);
    // Below, neither is known yet.
    for (src, name) in [(format!("{base}{other}"), "other"), (format!("{other}backend app\n    mode http\n    server s 10.0.0.1:80 from be:base\n{base}"), "base")] {
        assert!(errors(&format!("{front}{src}")).contains(&format!("выше нет секции backend, listen или defaults \"{name}\"")), "{src}");
    }
}

/// `add server` knows no `default-server` lines, and begins with nothing anyway.
#[test]
fn a_server_of_the_runtime_api_begins_with_nothing() {
    let read = |line: &str| {
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        uniproxy_import::server_line(uniproxy_import::Around::default(), "s1", &words, None)
    };
    assert_eq!(read("10.0.0.1:80 from none weight 7").unwrap().backend.weight, 7);
    assert!(read("10.0.0.1:80 from be:app").unwrap_err().contains("only 'none'"));
    assert!(read("10.0.0.1:80 weight 7 from none").unwrap_err().contains("unknown keyword"));
}
