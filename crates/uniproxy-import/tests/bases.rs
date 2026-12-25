//! `node`, `worker-id`, `description`, `ca-base`, `key-base` and `default-path` of the global section.

use crate::common;
use common::*;

fn client_auth_ca(cfg: &uniproxy_config::Config) -> String {
    let auth = cfg.sites.iter().find_map(|s| s.client_auth.as_ref()).expect("client_auth");
    auth.ca.to_string_lossy().into_owned()
}

#[test]
fn node_and_description_become_run_settings() {
    let src = "global\n\
               \x20   node edge-1\n\
               \x20   description Edge for the shop in Rome\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(cfg.run.node.as_deref(), Some("edge-1"));
    assert_eq!(cfg.run.description.as_deref(), Some("Edge for the shop in Rome"));
}

#[test]
fn worker_id_becomes_the_worker_identifier() {
    let src = "global\n\
               \x20   worker-id pop7-edge.1\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(cfg.run.worker_id.as_deref(), Some("pop7-edge.1"));
}

#[test]
fn a_variable_in_worker_id_is_empty_and_warned_about() {
    // HAProxy sets HAPROXY_WORKER_ID before it reads the file; this importer expands variables from
    // the environment of the process, where it is not set. The value is then empty, and the import says so.
    let src = "global\n\
               \x20   worker-id \"pop7-${HAPROXY_WORKER_ID}\"\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, d) = ok(src);
    assert_eq!(cfg.run.worker_id.as_deref(), Some("pop7-"));
    assert!(has_warning(&d, 2, "HAPROXY_WORKER_ID"));
}

#[test]
fn a_node_name_with_a_dot_is_an_error_at_its_line() {
    let d = fail("global\n\x20   node edge.1\n");
    assert!(has_error(&d, 2, "node"));
}

#[test]
fn ca_base_is_put_in_front_of_a_relative_ca_file() {
    let src = "global\n\
               \x20   ca-base /etc/ssl/ca\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8443 ssl crt /etc/ssl/site.pem ca-file clients.pem verify required\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(client_auth_ca(&cfg), "/etc/ssl/ca/clients.pem");
}

#[test]
fn an_absolute_ca_file_ignores_ca_base() {
    let src = "global\n\
               \x20   ca-base /etc/ssl/ca\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8443 ssl crt /etc/ssl/site.pem ca-file /opt/clients.pem verify required\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(client_auth_ca(&cfg), "/opt/clients.pem");
}

#[test]
fn default_path_origin_is_the_base_of_ca_files_too() {
    let src = "global\n\
               \x20   default-path origin /srv/tls\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8443 ssl crt /srv/tls/site.pem ca-file clients.pem verify required\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(client_auth_ca(&cfg), "/srv/tls/clients.pem");
}

#[test]
fn key_base_accepts_a_relative_key_that_sits_next_to_the_certificate() {
    let src = "crt-store web\n\
               \x20   key-base /etc/ssl\n\
               \x20   load crt \"/etc/ssl/site.pem\" key site.pem.key alias \"site\"\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8443 ssl crt \"@web/site\"\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let _ = ok(src);
}

#[test]
fn default_path_parent_is_a_warning_not_an_error() {
    let src = "global\n\
               \x20   default-path parent\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (_, diags) = ok(src);
    assert!(has_warning(&diags, 2, "parent"));
}
