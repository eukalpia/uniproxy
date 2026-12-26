//! `snippets` and `import`: what is written once and used in several places.

use uniproxy_config::from_yaml;

fn errors(src: &str) -> Vec<String> {
    from_yaml(src, "t.yaml").err().unwrap_or_default().iter().map(|e| e.to_string()).collect()
}

/// Whether both are the same configuration, but for the places in the file.
fn same(a: &str, b: &str) {
    let load = |src: &str| {
        let config = from_yaml(src, "t.yaml").unwrap_or_else(|e| panic!("{src}\n{}", e.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n")));
        // (The places are in the texts of rules alone.)
        let text = format!("{config:#?}");
        text.lines().filter(|l| !["line:", "col:"].iter().any(|k| l.trim_start().starts_with(k))).collect::<Vec<_>>().join("\n")
    };
    assert_eq!(load(a), load(b));
}

const SNIPPETS: &str = "\
snippets:
  app:
    to: \"${host}:${port:8080}\"
    retries: \"${retries:3}\"
    health: { path: \"/up-${host}\", every: \"${every:5s}\" }
    http_request: [\"set-header x-site ${host}\"]
  bots:
    - \"deny if { req.hdr(user-agent) -m sub -i ${what} }\"
    - \"set-header x-checked $${what}\"
  both:
    import: [{ app: { host: \"${host}\", retries: 5 } }]
    ssi: on
";

#[test]
fn a_snippet_is_what_one_would_have_written_out() {
    let used = "\
sites:
  a.test:
    import: { app: { host: a } }
  b.test:
    import: { app: { host: b, port: 9000, retries: 0, every: 1m } }
    compress: on
    http_request:
      - import: { bots: { what: bad } }
      - \"allow\"
  c.test:
    import: { both: { host: c } }
    routes_are: none
";
    let written = "\
sites:
  a.test:
    to: a:8080
    retries: 3
    health: { path: /up-a, every: 5s }
    http_request: [\"set-header x-site a\"]
  b.test:
    to: b:9000
    retries: 0
    health: { path: /up-b, every: 1m }
    compress: on
    http_request:
      - \"set-header x-site b\"
      - \"deny if { req.hdr(user-agent) -m sub -i bad }\"
      - \"set-header x-checked ${what}\"
      - \"allow\"
  c.test:
    to: c:8080
    retries: 5
    health: { path: /up-c, every: 5s }
    http_request: [\"set-header x-site c\"]
    ssi: on
";
    same(&format!("{SNIPPETS}{}", used.replace("    routes_are: none\n", "")), written);
    // An unknown key beside one is still an error, at its place.
    assert!(errors(&format!("{SNIPPETS}{used}"))[0].contains("t.yaml:24:5: неизвестный ключ \"routes_are\""), "{:?}", errors(&format!("{SNIPPETS}{used}")));
}

#[test]
fn an_argument_may_be_more_than_a_text() {
    same(
        "snippets:\n  s:\n    to: \"${servers}\"\n    timeouts: \"${t}\"\n    persist: \"${p:false}\"\nsites:\n  a.test:\n    import:\n      s:\n        servers: [{ addr: a:1, weight: 3 }, b:1]\n        t: { connect: 1s }\n        p: true\n",
        "sites:\n  a.test:\n    to: [{ addr: a:1, weight: 3 }, b:1]\n    timeouts: { connect: 1s }\n    persist: true\n",
    );
    // Blocks as items of a list.
    same(
        "snippets:\n  api: { path: /api/*, to: \"${to}\" }\nsites:\n  a.test:\n    routes:\n      - import: { api: { to: b:1 } }\n      - { import: { api: { to: c:1 } }, methods: [GET] }\n      - { to: a:1 }\n",
        "sites:\n  a.test:\n    routes:\n      - { path: /api/*, to: b:1 }\n      - { path: /api/*, to: c:1, methods: [GET] }\n      - { to: a:1 }\n",
    );
}

#[test]
fn nothing_is_hidden_and_mistakes_have_their_places() {
    let site = |import: &str, more: &str| format!("{SNIPPETS}sites:\n  a.test:\n    import: {import}\n{more}");
    for (src, place, message) in [
        // The line of the key in the site.
        (site("{ app: { host: a } }", "    retries: 1\n"), "t.yaml:16:5", "ключ \"retries\" задан и здесь, и в import"),
        (site("[{ app: { host: a } }, { both: { host: b } }]", ""), "t.yaml:3:5", "дважды в import"),
        (site("app", ""), "t.yaml:15:13", "\"app\" нужен аргумент \"host\""),
        (site("{ app: { host: a, prot: 1 } }", ""), "t.yaml:15:31", "нет ${prot}"),
        (site("ap", "    to: a:1\n"), "t.yaml:15:13", "в snippets нет \"ap\""),
        (site("{ app: a }", "    to: a:1\n"), "t.yaml:15:20", "ожидались аргументы"),
        (site("{ bots: { what: x } }", "    to: a:1\n"), "t.yaml:15:15", "— список, а здесь блок"),
        (site("{ app: { host: [a] } }", ""), "t.yaml:15:28", "нужна строка или число"),
        // A value that does not fit is told of where it was given.
        (site("{ app: { host: a, port: x } }", ""), "t.yaml:3:9", "x"),
        (site("{ app: { host: a, retries: 77 } }", ""), "t.yaml:15:40", "77"),
        ("snippets: { a: { import: b }, b: { import: a } }\nsites:\n  a.test:\n    import: a\n    to: a:1\n".into(), "t.yaml:1:44", "вставляет сам себя"),
        ("snippets: { a: 5 }\nsites:\n  a.test:\n    to: a:1\n".into(), "t.yaml:1:16", "блок или список"),
        ("snippets: { a: { \"${x}\": 1 } }\nsites:\n  a.test:\n    import: { a: { x: b } }\n    to: a:1\n".into(), "t.yaml:1:18", "аргументы не действуют"),
        ("snippets: { a: { to: \"${x\" } }\nsites:\n  a.test:\n    import: a\n".into(), "t.yaml:1:22", "без"),
        ("snippets: [a]\nsites:\n  a.test:\n    to: a:1\n".into(), "t.yaml:1:11", "ожидался блок"),
        ("sites:\n  a.test:\n    import: a\n    to: a:1\n".into(), "t.yaml:3:5", "неизвестный ключ \"import\""),
    ] {
        let told = errors(&src);
        assert!(told.iter().any(|e| e.starts_with(place) && e.contains(message)), "{src}\n{told:#?}");
    }
    // A mistake in a snippet is one, however often that is used.
    let many: String = (0..20).map(|i| format!("  s{i}.test:\n    import: bad\n")).collect();
    let told = errors(&format!("snippets:\n  bad: {{ to: a:1, helth: 1 }}\nsites:\n{many}"));
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].starts_with("t.yaml:2:19: неизвестный ключ \"helth\""), "{told:?}");
}

/// A few lines that would stand for ten to the power of eight.
#[test]
fn it_does_not_grow_without_an_end() {
    let mut src = "snippets:\n  l0: [a, a, a, a, a, a, a, a, a, a]\n".to_owned();
    for i in 1..8 {
        src += &format!("  l{i}: [{}]\n", vec![format!("{{ import: l{} }}", i - 1); 10].join(", "));
    }
    src += "sites:\n  a.test:\n    to: a:1\n    http_request: [{ import: l7 }]\n";
    let began = std::time::Instant::now();
    assert!(errors(&src).iter().any(|e| e.contains("больше 1000000 узлов")), "{:?}", errors(&src).len());
    assert!(began.elapsed() < std::time::Duration::from_secs(20), "{:?}", began.elapsed());
}
