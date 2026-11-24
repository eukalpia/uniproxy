//! JSON Schema для редакторов (`docs/config.schema.json`) должна совпадать с `json_schema()`.

use std::path::PathBuf;

fn schema_file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/config.schema.json")
}

#[test]
fn committed_schema_is_up_to_date() {
    let committed = std::fs::read_to_string(schema_file()).expect(
        "docs/config.schema.json must exist; regenerate it, see the ignored test write_schema_file",
    );
    assert!(
        committed == uniproxy_config::json_schema(),
        "docs/config.schema.json is out of date; regenerate with: cargo test -p uniproxy-config -- --ignored write_schema_file"
    );
}

#[test]
fn schema_is_draft_2020_12_json() {
    let value: serde_json::Value =
        serde_json::from_str(&uniproxy_config::json_schema()).expect("schema is valid JSON");
    assert_eq!(
        value["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(value["type"], "object");
    assert_eq!(value["additionalProperties"], false);
    for key in ["listen", "tls", "log", "limits", "sites", "tcp"] {
        assert!(
            value["properties"].get(key).is_some(),
            "missing top-level property {key}"
        );
    }
}

#[test]
#[ignore = "writes docs/config.schema.json; run on purpose after changing the schema"]
fn write_schema_file() {
    std::fs::write(schema_file(), uniproxy_config::json_schema()).expect("write schema");
}
