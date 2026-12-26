//! `signed` of sites and routes.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{KeySource, LinkForm, LinkKey, LinkPlace, LinkText, Secret, Signed, SignedUse};

const KEY: &str = "0123456789abcdef";

fn config(signed: &str) -> String {
    format!("sites:\n  a.test:\n    signed: {signed}\n    routes:\n      - {{ path: /a, to: 1.2.3.4:80, signed: off }}\n      - {{ to: 1.2.3.4:80 }}\n")
}

fn read(signed: &str) -> Signed {
    let c = from_yaml(&config(signed), "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let site = &c.sites[0];
    assert_eq!((&site.routes[0].signed, &site.routes[1].signed), (&Some(SignedUse::Off), &None));
    match &site.signed {
        Some(SignedUse::On(signed)) => signed.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_short_block_signs_the_whole_address_in_a_parameter() {
    let short = read(&format!("{{ keys: {KEY} }}"));
    assert_eq!(short.form, LinkForm::Hmac { place: LinkPlace::Query("sign".into()), prefix: None, client: false });
    assert_eq!(short.keys, [LinkKey { source: KeySource::Text(Secret(KEY.into())), file: "t.yaml".into(), line: 3, col: 21 }]);
}

#[test]
fn keys_come_from_the_text_the_environment_and_files() {
    let several = read(&format!("{{ keys: [\"env:CARGO_MANIFEST_DIR\", \"file:keys/old\", {KEY}], place: cookie, name: tok, prefix: 2, client: true }}"));
    let path = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let sources: Vec<_> = several.keys.iter().map(|k| k.source.clone()).collect();
    assert_eq!(sources, [KeySource::Text(Secret(path)), KeySource::File("keys/old".into()), KeySource::Text(Secret(KEY.into()))]);
    assert_eq!(several.form, LinkForm::Hmac { place: LinkPlace::Cookie("tok".into()), prefix: Some(2), client: true });
    assert!(!format!("{several:?}").contains(KEY), "no key in a message");
}

#[test]
fn the_text_of_nginx_is_taken_apart() {
    let old = read("{ keys: secret, md5: \"{expires}{uri}{client} {key}\", args: [sig, until] }");
    let text = vec![LinkText::Expires, LinkText::Uri, LinkText::Client, LinkText::Plain(" ".into()), LinkText::Key];
    assert_eq!(old.form, LinkForm::Md5 { text, signature: "sig".into(), expires: "until".into() });
    assert!(matches!(read("{ keys: s, md5: \"{path}{key}x\" }").form, LinkForm::Md5 { signature, expires, .. } if signature == "md5" && expires == "expires"));
}

#[test]
fn what_it_cannot_be_is_an_error_at_its_place() {
    let many = format!("{{ keys: [{}] }}", [KEY; 9].join(", "));
    for (value, message) in [
        ("on", "ключ: значение"),
        ("{ place: query }", "\"keys\""),
        ("{ keys: short }", "короче 16"),
        ("{ keys: \"\" }", "пустой ключ"),
        ("{ keys: \"file:\" }", "нужен путь"),
        ("{ keys: \"env:NO_SUCH_VARIABLE_HERE\" }", "не задана"),
        (many.as_str(), "не больше 8"),
        ("{ keys: 0123456789abcdef, place: header }", "place"),
        ("{ keys: 0123456789abcdef, place: path, name: x }", "нет имени"),
        ("{ keys: 0123456789abcdef, name: \"a b\" }", "неверное имя"),
        ("{ keys: 0123456789abcdef, prefix: 0 }", "от 1 до 16"),
        ("{ keys: 0123456789abcdef, prefix: 17 }", "от 1 до 16"),
        ("{ keys: 0123456789abcdef, args: [a, b] }", "только вместе с md5"),
        ("{ keys: s, md5: \"{uri}{key}\", client: true }", "вместе с md5"),
        ("{ keys: s, md5: \"{uri}{key}\", args: [a, a] }", "два разных имени"),
        ("{ keys: s, md5: \"{uri}{key}\", args: [a] }", "два разных имени"),
        ("{ keys: s, md5: \"{uri}{secret}\" }", "неизвестно {secret}"),
        ("{ keys: s, md5: \"{uri}{key\" }", "без"),
        ("{ keys: s, md5: \"{expires}{uri}\" }", "нет {key}"),
        ("{ keys: s, md5: \"{expires} {key}\" }", "нет {uri}"),
    ] {
        let errors = from_yaml(&config(value), "t.yaml").unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message) && e.to_string().contains("t.yaml:3:")), "{value:.60}: {errors:?}");
        assert!(!format!("{errors:?}").contains(KEY), "{errors:?}");
    }
}
