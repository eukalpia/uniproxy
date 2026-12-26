//! `show filter classes`, `show filter instances` and `show filter instance`.

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::api_more::api;
use crate::support::{admin_of, client, service};

const TOKEN: &str = "for-the-test";

/// The answers to `commands`, from a proxy that has every kind of filter but an agent.
fn answers(commands: &'static [&'static str]) -> Vec<String> {
    let yaml = "bandwidth:\n  slow: { upload: 1m/s }\n  shared: { download: 10m/s, per: src }\n  unused: { download: 1k/s }\n\
                sites:\n  a.test:\n    compress: { algorithms: [gzip], requests: gzip }\n    decompress: { response: auto }\n    cache: { size: 1m }\n\
                \x20   http_request:\n      - set-bandwidth-limit slow\n      - set-bandwidth-limit shared if { path_beg /big }\n    to: [\"127.0.0.1:1\"]\n\
                \x20 b.test:\n    to: [\"127.0.0.1:1\"]\n    health: off\n";
    rt::block_on(async move {
        let admin = admin_of(&service(yaml, HttpOptions::default()), Some(TOKEN));
        client(move || commands.iter().map(|c| api(admin, c, Some(TOKEN)).trim_end().to_owned()).collect()).await
    })
}

#[test]
fn the_filters_of_a_proxy_are_listed_in_their_order() {
    let got = answers(&["show filter instances a.test", "show filter instances a.test request", "show filter instances b.test", "show filter instances http response"]);
    let request = "request: http-comp-req > bwlim-in/slow";
    assert_eq!(
        got[0],
        format!("global: http-comp-req > bwlim-in/slow > decomp-res > http-comp-res > cache-store/a.test > bwlim-out/shared\n{request}\n\
                 response: decomp-res > http-comp-res > cache-store/a.test > bwlim-out/shared")
    );
    assert_eq!(got[1], request);
    assert_eq!(got[2], "global: <none>\nrequest: <none>\nresponse: <none>");
    assert_eq!(got[3], "response: <none>", "a frontend has no filters of its own");
}

#[test]
fn a_filter_says_what_it_is_set_to() {
    let got = answers(&["show filter instance a.test bwlim-out/shared", "show filter instance a.test http-comp-res", "show filter instance a.test bwlim-in"]);
    assert_eq!(got[0], "class:      bwlim-out\nid:         shared\nstate:      enabled\nsides:      global response\nargs:       limit 10485760 key src");
    assert!(got[1].contains("id:         <none>") && got[1].contains("args:       algo-res gzip"), "{}", got[1]);
    assert!(got[2].contains("default-limit 1048576 default-period 1000ms"), "the only one needs no id: {}", got[2]);
}

#[test]
fn the_classes_are_listed_and_wrong_questions_are_answered() {
    let got = answers(&[
        "show filter classes request",
        "show filter classes",
        "show filter classes sideways",
        "show filter instances",
        "show filter instances nowhere",
        "show filter instance a.test",
        "show filter instance a.test what",
        "show filter instance a.test spoe",
        "show filter instance a.test bwlim-out/x",
    ]);
    assert_eq!(got[0], "request: spoe > decomp-req > http-comp-req > fcgi > bwlim-in");
    assert_eq!(got[1].lines().count(), 3);
    for (answer, why) in got[2..].iter().zip([
        "'global', 'request' or 'response' expected",
        "a proxy name is expected",
        "unknown proxy",
        "(class[/id]) are expected",
        "unknown filter class",
        "no instance of this class",
        "unknown instance",
    ]) {
        assert!(answer.contains(why), "{answer}");
    }
}

/// Whoever sends several commands sees where each answer ends.
#[test]
fn an_error_ends_its_line() {
    let commands = ["show filter classes sideways", "show filter sideways", "show filter instances nowhere", "show filter instance a.test what"];
    rt::block_on(async move {
        let admin = admin_of(&service("sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    health: off\n", HttpOptions::default()), Some(TOKEN));
        let said = client(move || commands.map(|c| api(admin, c, Some(TOKEN)))).await;
        assert!(said.iter().all(|s| s.ends_with("expected\n") || s.ends_with("proxy\n") || s.ends_with("class\n")), "{said:?}");
    });
}

/// As many as the documentation says: a line for every server of a large backend.
#[test]
fn a_request_may_have_a_thousand_commands() {
    rt::block_on(async move {
        let admin = admin_of(&service("sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    health: off\n", HttpOptions::default()), Some(TOKEN));
        let said = client(move || [1024, 1025].map(|n| api(admin, &"show version\n".repeat(n), Some(TOKEN)))).await;
        assert!(said[0].lines().filter(|l| !l.is_empty()).count() == 1024, "{}", said[0].len());
        assert!(said[1].contains("at most 1024"), "{}", said[1]);
    });
}
