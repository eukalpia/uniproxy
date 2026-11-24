//! Золотой файл: реалистичный конфиг превращается в ожидаемый YAML и ожидаемые диагностики.

#[test]
fn realistic_production_config_matches_golden_yaml() {
    let c = uniproxy_import::convert(include_str!("golden/site.cfg"), "site.cfg", None);
    let yaml = c
        .yaml
        .expect("golden-конфиг должен конвертироваться без ошибок");
    assert_eq!(yaml, include_str!("golden/site.yaml"));
}

#[test]
fn realistic_production_config_matches_golden_diagnostics() {
    let c = uniproxy_import::convert(include_str!("golden/site.cfg"), "site.cfg", None);
    let mut rendered = String::new();
    for d in &c.diagnostics {
        let sev = match d.severity {
            uniproxy_import::Severity::Warning => "warning",
            uniproxy_import::Severity::Error => "error",
        };
        rendered.push_str(&format!("{}\t{}\t{}\n", d.line, sev, d.message));
    }
    assert_eq!(rendered, include_str!("golden/site.diag"));
}
