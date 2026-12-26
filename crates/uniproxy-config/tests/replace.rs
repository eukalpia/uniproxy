//! `replace` of sites and routes.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Replace, ReplaceUse};

fn config(replace: &str) -> String {
    format!("sites:\n  a.test:\n    replace: {replace}\n    routes:\n      - {{ path: /a, to: 1.2.3.4:80, replace: off }}\n      - {{ to: 1.2.3.4:80 }}\n")
}

fn read(replace: &str) -> Replace {
    let c = from_yaml(&config(replace), "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let site = &c.sites[0];
    assert_eq!((&site.routes[0].replace, &site.routes[1].replace), (&Some(ReplaceUse::Off), &None));
    match &site.replace {
        Some(ReplaceUse::On(replace)) => replace.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn it_is_a_list_or_a_block() {
    let short = read("[{ from: \"http://old\", to: \"https://new\" }, { from: a, to: \"\", once: true }]");
    assert_eq!((short.types.as_slice(), short.ignore_case), (&["text/html".to_owned()][..], false));
    let strings: Vec<_> = short.strings.iter().map(|r| (r.from.as_str(), r.to.text.as_str(), r.once, r.is_format())).collect();
    assert_eq!(strings, [("http://old", "https://new", false, false), ("a", "", true, false)]);
    assert_eq!((short.strings[1].to.line, short.strings[1].to.col > 40), (3, true));

    let block = read("{ types: [Text/CSS, text/*], ignore_case: true, strings: [{ from: \"100%\", to: \"%[src] 100%%\" }] }");
    let around = read("{ before: \"<!-- %[src] -->\", after: \"\" }");
    let texts = [&around.before, &around.after].map(|t| t.as_ref().map(|t| (t.text.as_str(), uniproxy_config::model::is_format(t))));
    assert_eq!((texts, around.strings.len(), block.before.is_none()), ([Some(("<!-- %[src] -->", true)), Some(("", false))], 0, true));
    assert_eq!((block.types.as_slice(), block.ignore_case, block.strings[0].is_format()), (&["text/css".to_owned(), "text/*".to_owned()][..], true, true));
}

#[test]
fn what_it_cannot_be_is_an_error_at_its_place() {
    let long = format!("[{{ from: {}, to: b }}]", "x".repeat(1025));
    let many = format!("[{}]", (0..101).map(|i| format!("{{ from: a{i}, to: b }}")).collect::<Vec<_>>().join(", "));
    for (value, message) in [
        ("on", "ожидался список"),
        ("[]", "от 1 до 100"),
        (many.as_str(), "от 1 до 100"),
        ("[a]", "ключ: значение"),
        ("[{ from: a }]", "\"to\""),
        ("[{ to: a }]", "\"from\""),
        ("[{ from: \"\", to: a }]", "от 1 до 1024"),
        (long.as_str(), "от 1 до 1024"),
        ("[{ from: a, to: b, all: true }]", "неизвестный ключ"),
        ("[{ from: a, to: b }, { from: a, to: c }]", "уже есть"),
        ("{ ignore_case: true, strings: [{ from: a, to: b }, { from: A, to: c }] }", "уже есть"),
        ("{ types: [text/html] }", "\"strings\""),
        ("{ before: [a] }", "ожидалась строка"),
        ("{ after: a, strings: [] }", "от 1 до 100"),
        ("{ types: [html], strings: [{ from: a, to: b }] }", "неверный тип"),
    ] {
        let errors = from_yaml(&config(value), "t.yaml").unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message) && e.to_string().contains("t.yaml:3:")), "{value:.60}: {errors:?}");
    }
    assert!(from_yaml(&config("[{ from: a, to: b }, { from: A, to: c }]"), "t.yaml").is_ok());
}
