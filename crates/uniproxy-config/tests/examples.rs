//! Все примеры в `examples/*.yaml` обязаны загружаться без ошибок.

use std::path::PathBuf;
use uniproxy_config::from_yaml;

#[test]
fn every_example_loads() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut found = 0;
    for entry in std::fs::read_dir(&dir).expect("examples dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        found += 1;
        let src = std::fs::read_to_string(&path).expect("read example");
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if let Err(list) = from_yaml(&src, &name) {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("example {name} failed:\n{}", lines.join("\n"));
        }
    }
    assert!(found >= 4, "expected at least 4 examples, found {found}");
}
