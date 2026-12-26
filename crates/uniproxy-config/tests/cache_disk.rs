//! `cache.disk` of a site.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ByteSize, CacheDisk};

fn errs(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

fn disk(block: &str) -> Option<CacheDisk> {
    let src = format!("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache: {{ size: 100m{block} }}\n");
    from_yaml(&src, "config.yaml").unwrap_or_else(|e| panic!("{e:#?}\n{src}")).sites.remove(0).cache.unwrap().disk
}

const M: u64 = 1 << 20;
const G: u64 = 1 << 30;

#[test]
fn a_disk_is_told_with_its_place_and_its_size() {
    assert_eq!(disk(""), None);
    let of = |max_object, size, min_free| Some(CacheDisk { path: "/var/cache/a".into(), size: ByteSize(size), max_object: ByteSize(max_object), min_free: ByteSize(min_free) });
    assert_eq!(disk(", disk: { path: /var/cache/a, size: 10g, max_object: 2g, min_free: 5g }"), of(2 * G, 10 * G, 5 * G));
    assert_eq!(disk(", disk: { path: /var/cache/a, size: 100g }"), of(G, 100 * G, G));
    assert_eq!(disk(", disk: { path: /var/cache/a, size: 100m }"), of(10 * M, 100 * M, G));
}

#[test]
fn what_is_wrong_with_it_is_told_at_its_place() {
    let one = |block: &str, expected: &str| {
        let src = format!("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache:\n      size: 100m\n      disk: {block}\n");
        assert_eq!(errs(&src), [expected], "{block}");
    };
    one("{ size: 1g }", "config.yaml:6:13: обязательный ключ \"path\" отсутствует");
    one("{ path: /c }", "config.yaml:6:13: обязательный ключ \"size\" отсутствует");
    one("{ path: /c, size: 1g, max_object: 600m }", "config.yaml:6:13: max_object не может быть больше половины size");
    for path in ["/", "\"\"", "/a/.."] {
        one(&format!("{{ path: {path}, size: 1g }}"), "config.yaml:6:21: path: ожидался каталог только для кеша, например /var/cache/uniproxy");
    }
    one("{ path: \"a\\nb\", size: 1g }", "config.yaml:6:21: в path не может быть управляющих символов");
}

#[test]
fn two_sites_have_two_directories() {
    let sites = |a: &str, b: &str| {
        let site = |host: &str, path: &str| format!("  {host}:\n    to: 1.2.3.4:80\n    cache: {{ size: 1m, disk: {{ path: {path}, size: 1g }} }}\n");
        errs(&format!("sites:\n{}{}", site("a.com", a), site("b.com", b)))
    };
    assert!(sites("/var/cache/a", "/var/cache/b").is_empty());
    // One beside the files of the other, or a name that only looks like one of its parts.
    for (a, b) in [("/var/cache/a", "/var/cache/a/b"), ("/var/cache/a", "/var/cache/a/0x"), ("/var/cache/a", "/var/cache/ab"), ("a", "b"), ("a", "../a")] {
        assert_eq!(sites(a, b), [""; 0], "{a} {b}");
    }
    let here = std::env::current_dir().unwrap().join("cache");
    let here = here.to_str().unwrap();
    for (a, b) in [("cache", "./cache/"), ("cache", "x/../cache"), ("cache", here), (here, "cache"), ("/var/cache/a/3f", "/var/cache/a"), ("/var/cache/a", "/var/cache/a/3f/00")] {
        let errors = sites(a, b);
        assert!(errors.len() == 1 && errors[0].contains("уже занят кешем сайта a.com"), "{a} {b}: {errors:?}");
    }
    for same in ["/var/cache/a", "/var//cache/a/", "/var/cache/./a", "/var/cache/b/../a"] {
        let errors = sites("/var/cache/a", same);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("config.yaml:7:") && errors[0].contains("каталог /var/cache/a уже занят кешем сайта a.com"), "{errors:?}");
    }
}
