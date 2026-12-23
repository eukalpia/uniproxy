//! `run.node` and `run.description`: the name and the text of this node.

use uniproxy_config::from_yaml;

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

#[test]
fn node_and_description_are_decoded() {
    let src = format!("run: {{ node: edge-1_eu, description: \"Edge in Rome\" }}\n{SITE}");
    let c = from_yaml(&src, "t.yaml").unwrap();
    assert_eq!(c.run.node.as_deref(), Some("edge-1_eu"));
    assert_eq!(c.run.description.as_deref(), Some("Edge in Rome"));
}

#[test]
fn both_are_absent_by_default() {
    let c = from_yaml(SITE, "t.yaml").unwrap();
    assert_eq!(c.run.node, None);
    assert_eq!(c.run.description, None);
}

#[test]
fn a_node_name_with_a_dot_or_a_space_is_refused_at_its_place() {
    for bad in ["edge.1", "edge 1", ""] {
        let src = format!("run:\n  node: \"{bad}\"\n{SITE}");
        let errs = from_yaml(&src, "t.yaml").unwrap_err();
        assert_eq!(errs.len(), 1, "{bad:?}: {errs:?}");
        assert_eq!(errs[0].line, 2, "{bad:?}");
    }
}

#[test]
fn a_control_character_in_the_description_is_refused() {
    let src = format!("run:\n  description: \"a\\tb\"\n{SITE}");
    assert!(from_yaml(&src, "t.yaml").is_err());
}
