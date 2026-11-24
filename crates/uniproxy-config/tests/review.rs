//! Review probes: print what the loader says about tricky inputs.
use uniproxy_config::from_yaml;

fn show(name: &str, src: &str) {
    match from_yaml(src, "c.yaml") {
        Ok(c) => println!("== {name}: OK\n{c:#?}\n"),
        Err(es) => {
            println!("== {name}: {} error(s)", es.len());
            for e in es {
                println!("   {e}");
            }
        }
    }
}

#[test]
#[ignore]
fn probes() {
    show("minimal", "sites:\n  example.com:\n    to: [10.0.0.1:8080]\n");
    show("typo", "sites:\n  a.com:\n    to: [x:80]\n    helth: {}\n");
    show("norway bool", "sites:\n  a.com:\n    to: [x:80]\n    tls: no\n");
    show("dup site", "sites:\n  a.com:\n    to: [x:80]\n  a.com:\n    to: [y:80]\n");
    show("dup site case", "sites:\n  A.com:\n    to: [x:80]\n  a.COM:\n    to: [y:80]\n");
    show("alias bomb", "a: &a [x, x]\nb: &b [*a, *a]\nsites:\n  a.com:\n    to: [x:80]\n");
    show("empty", "");
    show("only comment", "# nothing\n");
    show("site no to", "sites:\n  a.com: {}\n");
    show("bad host key", "sites:\n  \"evil.com, good.com\":\n    to: [x:80]\n");
    show("port 0", "sites:\n  a.com:\n    to: [x:0]\n");
    show("to empty", "sites:\n  a.com:\n    to: []\n");
    show("duration bare", "sites:\n  a.com:\n    to: [x:80]\n    routes: []\n");
    show("tab indent", "sites:\n\ta.com:\n    to: [x:80]\n");
    show("float weight", "sites:\n  a.com:\n    routes:\n      - path: /*\n        to: [{addr: x:80, weight: 1.5}]\n");
    show("huge duration", "sites:\n  a.com:\n    routes:\n      - path: /*\n        to: [x:80]\n        timeouts: {connect: 99999999999999999999h}\n");
    show("ipv6 backend", "sites:\n  a.com:\n    to: [\"[::1]:80\"]\n");
    show("tcp", "tcp:\n  - listen: \":5432\"\n    to: [db1:5432]\n");
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2000))]

    /// Arbitrary text never panics the loader.
    #[test]
    fn arbitrary_text_never_panics(src in "\\PC{0,400}") {
        let _ = from_yaml(&src, "c.yaml");
    }

    /// YAML-shaped soup built from the format's own vocabulary never panics either.
    #[test]
    fn yaml_soup_never_panics(parts in proptest::collection::vec(proptest::sample::select(vec![
        "sites:", "\n", "  ", "    ", "a.com:", "to:", "[", "]", "{", "}", ",", "x:80", "routes:", "- ",
        "path: /*", "health:", "every: 5s", "tcp:", "listen: \":1\"", "&a ", "*a", "!!str ", "---\n",
        "\"", "'", "#", ":", "weight: 3", "redirect:", "code: 301", "tls: off", "rate_limit: 1/s per ip",
    ]), 0..60)) {
        let src: String = parts.concat();
        let _ = from_yaml(&src, "c.yaml");
    }
}
