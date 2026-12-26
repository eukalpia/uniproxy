//! `visitor_id` of a site becomes rules around its own.

use uniproxy_config::from_yaml;

/// The rules on requests and those on all answers.
fn rules(site: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let config = from_yaml(&format!("sites:\n  a.test:\n    to: 1.2.3.4:80\n{site}"), "t.yaml").map_err(|e| e.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))?;
    let texts = |rules: &[uniproxy_config::model::RuleText]| rules.iter().map(|r| r.text.clone()).collect();
    Ok((texts(&config.sites[0].http_request), texts(&config.sites[0].http_after_response)))
}

#[test]
fn its_rules_are_around_those_of_the_site() {
    let (request, after) = rules("    visitor_id: on\n    http_request: [\"allow\"]\n    http_after_response: [\"del-header server\"]\n").unwrap();
    assert_eq!((request.len(), request[4].as_str(), after.len(), after[0].as_str()), (5, "allow", 2, "del-header server"));
    assert!(after[1].contains("\"visitor=%[var(txn.visitor_new)]; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly; Secure\""), "{}", after[1]);
    for off in ["", "    visitor_id: off\n"] {
        assert_eq!(rules(off).unwrap(), (Vec::new(), Vec::new()));
    }
}

/// A browser takes no `Secure` cookie over plain HTTP, and would be a new visitor every time.
#[test]
fn a_site_without_tls_where_it_is_served_has_a_cookie_for_plain_http() {
    let cookie = |listen: &str, key: &str, block: &str| {
        let yaml = format!("listen: {{ {listen} }}\nsites:\n  {key}:\n    to: 1.2.3.4:80\n    visitor_id: {block}\n");
        from_yaml(&yaml, "t.yaml").map(|c| c.sites[0].http_after_response[0].text.contains("; Secure")).map_err(|e| e[0].to_string())
    };
    let more = |tls: bool| format!("more: {{ in: {{ address: \":8080\", tls: {tls} }} }}");
    assert_eq!(cookie("http: \":80\"", "a.test", "on"), Ok(true));
    assert_eq!(cookie("http: \":80\", https: off", "a.test", "on"), Ok(false));
    assert_eq!(cookie(&more(false), "\"a.test@in\"", "on"), Ok(false));
    assert_eq!(cookie(&more(false), "\"a.test@in\"", "{ secure: true }"), Ok(true), "the operator knows better");
    assert!(cookie(&more(false), "\"a.test@in\"", "{ same_site: none }").unwrap_err().contains("secure"));
}

#[test]
fn the_cookie_is_as_the_block_says() {
    let cookie = |site: &str| rules(site).unwrap().1.pop().unwrap().split('"').nth(1).unwrap().to_owned();
    assert_eq!(cookie("    tls: off\n    visitor_id: on\n"), "visitor=%[var(txn.visitor_new)]; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly");
    assert_eq!(
        cookie("    visitor_id: { name: uid, max_age: 1h, domain: Example.com, path: /shop, same_site: none, http_only: false }\n"),
        "uid=%[var(txn.visitor_new)]; Path=/shop; Max-Age=3600; Domain=example.com; SameSite=None; Secure"
    );
    assert!(cookie("    visitor_id: { max_age: 30d }\n").contains("; Max-Age=2592000;"));
    assert_eq!(cookie("    visitor_id: { max_age: session, same_site: off, secure: false }\n"), "visitor=%[var(txn.visitor_new)]; Path=/; HttpOnly");
}

#[test]
fn what_it_cannot_be_is_an_error_at_its_place() {
    for (value, message) in [
        ("yes", "on, off или блок"),
        ("{ name: \"a b\" }", "имя cookie"),
        ("{ name: \"a=b;\" }", "имя cookie"),
        ("{ domain: \"a.test; Secure\" }", "домен"),
        ("{ path: \"/a;b\" }", "путь"),
        ("{ path: \"/%[src]\" }", "путь"),
        ("{ path: a }", "путь"),
        ("{ same_site: Lax2 }", "same_site"),
        ("{ same_site: none, secure: false }", "без secure"),
        ("{ max_age: long }", "t.yaml:4:"),
        ("{ max_age: 030d }", "t.yaml:4:"),
        ("{ max_age: 99999999999999999999d }", "t.yaml:4:"),
        ("{ max_age: 0d }", "t.yaml:4:"),
        ("{ flags: 1 }", "неизвестный ключ"),
    ] {
        let errors = rules(&format!("    visitor_id: {value}\n")).unwrap_err();
        assert!(errors.contains(message) && errors.contains("t.yaml:4:"), "{value}: {errors}");
    }
}
