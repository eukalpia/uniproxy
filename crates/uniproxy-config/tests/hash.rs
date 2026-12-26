//! `hash` on HTTP routes: `hash-type` (method, function, avalanche) and `hash-balance-factor`.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(src: &str) -> Config {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("expected Ok, got errors:\n{}", lines.join("\n"));
        }
    }
}

fn errors(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

fn proxy(c: &Config) -> &Proxy {
    match &c.sites[0].routes[0].action {
        Action::Proxy(p) => p,
        other => panic!("expected proxy, got {other:?}"),
    }
}

/// A route whose only option is `hash` with the given body (indented under `hash:`).
fn with_hash(body: &str) -> String {
    format!("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    balance: source\n    hash:\n{body}")
}

#[test]
fn hash_is_rendezvous_with_no_factor_by_default() {
    let c = load("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n");
    assert_eq!(proxy(&c).hash, HashConfig::default());
    assert_eq!(proxy(&c).hash.method, HashMethod::Rendezvous);
    assert_eq!(proxy(&c).hash.balance_factor, None);
}

#[test]
fn hash_block_is_read_on_a_short_form_site() {
    let src = with_hash(
        "      method: consistent\n      function: djb2\n      avalanche: true\n      balance_factor: 150\n",
    );
    let h = proxy(&load(&src)).hash;
    assert_eq!(h.method, HashMethod::Consistent);
    assert_eq!(h.function, HashFunction::Djb2);
    assert!(h.avalanche);
    assert_eq!(h.balance_factor, Some(150));
}

#[test]
fn map_based_and_every_function_name_parse() {
    for (name, want) in [("sdbm", HashFunction::Sdbm), ("djb2", HashFunction::Djb2), ("wt6", HashFunction::Wt6), ("crc32", HashFunction::Crc32), ("none", HashFunction::None)] {
        let h = proxy(&load(&with_hash(&format!("      method: map-based\n      function: {name}\n")))).hash;
        assert_eq!(h.method, HashMethod::MapBased);
        assert_eq!(h.function, want, "function {name}");
    }
}

#[test]
fn balance_factor_zero_is_off_and_one_to_hundred_is_refused() {
    let off = proxy(&load(&with_hash("      balance_factor: 0\n"))).hash;
    assert_eq!(off.balance_factor, None);

    for bad in ["1", "99", "100"] {
        let e = errors(&with_hash(&format!("      balance_factor: {bad}\n")));
        assert!(e.iter().any(|m| m.contains("balance_factor") && m.contains("больше 100")), "factor {bad}: {e:?}");
    }
    let above = proxy(&load(&with_hash("      balance_factor: 101\n"))).hash;
    assert_eq!(above.balance_factor, Some(101));
}

#[test]
fn unknown_method_and_function_are_refused() {
    let e = errors(&with_hash("      method: ring\n"));
    assert!(e.iter().any(|m| m.contains("неизвестный метод хеширования")), "{e:?}");
    let e = errors(&with_hash("      function: md5\n"));
    assert!(e.iter().any(|m| m.contains("неизвестная хеш-функция")), "{e:?}");
}

#[test]
fn unknown_hash_key_is_refused() {
    let e = errors(&with_hash("      methd: consistent\n"));
    assert!(e.iter().any(|m| m.contains("methd")), "{e:?}");
}

#[test]
fn hash_is_refused_with_redirect() {
    let src = "sites:\n  a.test:\n    routes:\n      - path: /old\n        redirect:\n          to: \"https://a.test/new\"\n        hash:\n          method: consistent\n";
    let e = errors(src);
    assert!(e.iter().any(|m| m.contains("\"hash\"") && m.contains("redirect")), "{e:?}");
}

#[test]
fn affinity_is_one_of_three_words() {
    let of = |body: &str| proxy(&load(&with_hash(body))).hash.affinity;
    assert_eq!(of("      method: consistent\n"), Affinity::MaxConn);
    assert_eq!((of("      affinity: always\n"), of("      affinity: maxqueue\n")), (Affinity::Always, Affinity::MaxQueue));
    assert!(errors(&with_hash("      affinity: never\n")).iter().any(|m| m.contains("affinity")));
}
