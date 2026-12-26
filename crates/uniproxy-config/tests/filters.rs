//! Which filters the configuration puts to work.

use uniproxy_config::filters::of_listener;
use uniproxy_config::from_yaml;

#[test]
fn a_listener_has_the_limits_that_its_rules_name() {
    let yaml = "bandwidth:\n  up: { upload: 1m/s }\n  other: { upload: 1m/s }\ntcp:\n  - listen: \":5432\"\n    to: [\"10.0.0.1:5432\"]\n    tcp_request: [\"content set-bandwidth-limit up\"]\n";
    let config = from_yaml(yaml, "t.yaml").unwrap();
    let found = of_listener(&config, &config.tcp[0]);
    assert_eq!(found.iter().map(|f| (f.class, f.id.as_deref())).collect::<Vec<_>>(), [("bwlim-in", Some("up"))]);
}
