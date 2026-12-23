//! Золотой файл: реалистичный конфиг превращается в ожидаемый YAML и ожидаемые диагностики.

#[test]
fn realistic_production_config_matches_golden_yaml() {
    let c = uniproxy_import::convert(include_str!("golden/site.cfg"), "site.cfg", None);
    let yaml = c
        .yaml
        .expect("golden-конфиг должен конвертироваться без ошибок");
    assert_eq!(yaml, include_str!("golden/site.yaml"));
}

fn rendered(c: &uniproxy_import::Conversion) -> String {
    let severity = |s| match s {
        uniproxy_import::Severity::Warning => "warning",
        uniproxy_import::Severity::Error => "error",
    };
    c.diagnostics.iter().map(|d| format!("{}\t{}\t{}\n", d.line, severity(d.severity), d.message)).collect()
}

#[test]
fn realistic_production_config_matches_golden_diagnostics() {
    let c = uniproxy_import::convert(include_str!("golden/site.cfg"), "site.cfg", None);
    assert_eq!(rendered(&c), include_str!("golden/site.diag"));
}

/// Writes the expected files anew, for a look at what a change does to them:
/// `cargo test -p uniproxy-import --test all -- --ignored write_the_golden_files`.
#[test]
#[ignore]
fn write_the_golden_files() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let c = uniproxy_import::convert(include_str!("golden/site.cfg"), "site.cfg", None);
    std::fs::write(dir.join("site.yaml"), c.yaml.as_ref().unwrap()).unwrap();
    std::fs::write(dir.join("site.diag"), rendered(&c)).unwrap();
}
