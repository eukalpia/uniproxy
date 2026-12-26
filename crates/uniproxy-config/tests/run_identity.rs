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

#[test]
fn worker_id_is_decoded_and_absent_by_default() {
    let src = format!("run: {{ worker_id: \"pop7-node1.inst3_a:b-1\" }}\n{SITE}");
    let c = from_yaml(&src, "t.yaml").unwrap();
    assert_eq!(c.run.worker_id.as_deref(), Some("pop7-node1.inst3_a:b-1"));
    assert_eq!(from_yaml(SITE, "t.yaml").unwrap().run.worker_id, None);
}

#[test]
fn a_worker_id_with_a_space_or_too_long_is_refused_at_its_place() {
    let long = "x".repeat(128);
    for bad in ["edge 1", "", long.as_str()] {
        let src = format!("run:\n  worker_id: \"{bad}\"\n{SITE}");
        let errs = from_yaml(&src, "t.yaml").unwrap_err();
        assert_eq!(errs.len(), 1, "{bad:?}: {errs:?}");
        assert_eq!(errs[0].line, 2, "{bad:?}");
    }
}

#[test]
fn how_the_process_starts_and_what_it_lets_in() {
    let c = from_yaml(
        &format!("run: {{ quiet: true, zero_warning: true, warn_blocked_after: 50ms, nice: -5, nice_at_start: 10, proxy_v2_never_local: true, jwt_decrypt_alg: [dir] }}\napi: {{ max_payload: 1m }}\nlimits: {{ max_checks: 50 }}\n{SITE}"),
        "t.yaml",
    )
    .unwrap();
    assert!(c.run.quiet && c.run.zero_warning && c.run.proxy_v2_never_local);
    assert_eq!((c.run.warn_blocked_after, c.run.nice, c.run.nice_at_start), (Some(std::time::Duration::from_millis(50)), Some(-5), Some(10)));
    assert_eq!((c.run.jwt_decrypt_alg.as_deref(), &c.run.jwt_decrypt_enc), (Some(&["dir".to_owned()][..]), &None));
    assert_eq!((c.api.max_payload.0, c.limits.max_checks), (1 << 20, 50));
    for (bad, needle) in [("run: { nice: 20 }", "от -20 до 19"), ("run: { warn_blocked_after: 2s }", "от 1ms до 1s"), ("api: { max_payload: 512b }", "от 1k до 64m"), ("limits: { max_checks: -1 }", "max_checks")] {
        let e = from_yaml(&format!("{bad}\n{SITE}"), "t.yaml").unwrap_err();
        assert!(e.iter().any(|e| e.to_string().contains(needle)), "{bad}: {e:?}");
    }
}

#[test]
fn the_secret_of_a_cluster_is_long_and_is_not_shown() {
    let c = from_yaml(&format!("run: {{ cluster_secret: 0123456789abcdef }}\n{SITE}"), "t.yaml").unwrap();
    assert_eq!(c.run.cluster_secret.as_ref().unwrap().0, "0123456789abcdef");
    assert!(!format!("{c:?}").contains("0123456789abcdef"));
    let e = from_yaml(&format!("run: {{ cluster_secret: short }}\n{SITE}"), "t.yaml").unwrap_err();
    assert!(e[0].to_string().contains("16"), "{e:?}");
}

#[test]
fn streams_elasticity_is_off_or_at_least_one_stream_for_each() {
    let of = |n: &str| from_yaml(&format!("limits: {{ streams_elasticity: {n} }}\n{SITE}"), "t.yaml");
    assert_eq!([of("0"), of("100"), of("1500")].map(|c| c.unwrap().limits.streams_elasticity), [0, 100, 1500]);
    assert!(of("99").is_err() && of("-1").is_err());
}
