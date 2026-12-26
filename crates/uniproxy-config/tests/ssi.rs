//! `ssi` of sites and routes.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ByteSize, Ssi, SsiUse};

fn config(ssi: &str) -> String {
    format!("sites:\n  a.test:\n    ssi: {ssi}\n    routes:\n      - {{ path: /a, to: 1.2.3.4:80, ssi: off }}\n      - {{ to: 1.2.3.4:80 }}\n")
}

fn read(ssi: &str) -> Option<SsiUse> {
    let c = from_yaml(&config(ssi), "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let site = &c.sites[0];
    assert_eq!((&site.routes[0].ssi, &site.routes[1].ssi), (&Some(SsiUse::Off), &None));
    site.ssi.clone()
}

#[test]
fn it_is_a_word_or_a_block() {
    let default = Ssi { types: vec!["text/html".into()], silent: false, max_includes: 100, max_size: ByteSize(1 << 20), timeout: Duration::from_secs(10) };
    assert_eq!(read("on"), Some(SsiUse::On(default.clone())));
    assert_eq!(read("off"), Some(SsiUse::Off));
    assert_eq!(read("{}"), Some(SsiUse::On(default)));
    let own = Ssi { types: vec!["text/*".into()], silent: true, max_includes: 5, max_size: ByteSize(1024), timeout: Duration::from_secs(1) };
    assert_eq!(read("{ types: [Text/*], silent: true, max_includes: 5, max_size: 1k, timeout: 1s }"), Some(SsiUse::On(own)));
}

#[test]
fn what_it_cannot_be_is_an_error_at_its_place() {
    for (value, message) in [
        ("true", "on, off или блок"),
        ("[a]", "ключ: значение"),
        ("{ types: [html] }", "неверный тип"),
        ("{ silent: 1 }", "true или false"),
        ("{ max_includes: 0 }", "max_includes"),
        ("{ max_size: 17m }", "до 16m"),
        ("{ exec: true }", "неизвестный ключ"),
    ] {
        let errors = from_yaml(&config(value), "t.yaml").unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message) && e.to_string().contains("t.yaml:3:")), "{value}: {errors:?}");
    }
}
