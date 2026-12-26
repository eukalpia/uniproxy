//! `charset` of sites and routes becomes a rule on the answers.

use uniproxy_config::from_yaml;

fn load(value: &str) -> Result<[Vec<String>; 2], String> {
    let yaml = format!("sites:\n  a.test:\n    charset: {value}\n    http_response: [\"del-header server\"]\n    routes:\n      - {{ to: 1.2.3.4:80, charset: off }}\n");
    let config = from_yaml(&yaml, "t.yaml").map_err(|e| e.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))?;
    let site = &config.sites[0];
    Ok([&site.http_response, &site.routes[0].http_response].map(|rules| rules.iter().map(|r| r.text.clone()).collect()))
}

#[test]
fn it_comes_after_the_rules_of_the_operator() {
    let [site, route] = load("utf-8").unwrap();
    assert_eq!((site.len(), site[0].as_str()), (2, "del-header server"));
    assert!(site[1].starts_with("set-header Content-Type \"%[res.hdr(content-type)]; charset=utf-8\" if { res.hdr(content-type) -m reg -i ^(text/html|"), "{}", site[1]);
    assert_eq!(route, ["set-var(txn.charset_off) bool(true)"]);
    let [site, _] = load("{ name: windows-1251, types: [text/*, application/x.y+z] }").unwrap();
    assert!(site[1].contains("charset=windows-1251\"") && site[1].contains("^(text/[^;,]+|application/x\\.y\\+z)$"), "{}", site[1]);
}

#[test]
fn a_name_cannot_be_more_than_one() {
    for (value, message) in [("\"utf-8; x\"", "charset"), ("\"a\\\" if TRUE\"", "charset"), ("\"\"", "charset"), ("[a]", "ожидалась строка"), ("{ types: [text/html] }", "\"name\""), ("{ name: a, types: [html] }", "неверный тип"), ("{ name: a, body: true }", "неизвестный ключ")] {
        let errors = load(value).unwrap_err();
        assert!(errors.contains(message) && errors.contains("t.yaml:3:"), "{value}: {errors}");
    }
}
