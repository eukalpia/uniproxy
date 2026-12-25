//! Runtime API over HTTP, the second batch: agents, process variables, and the maxima
//! columns of `show stat`.

use crate::api_more::{TOKEN, api, with_rig};

#[test]
fn enable_agent_needs_an_agent_check_and_disable_agent_always_works() {
    let out = with_rig(|r| {
        let name = r.server.clone();
        vec![
            api(r.admin, &format!("enable agent {name}"), Some(TOKEN)),
            api(r.admin, &format!("disable agent {name}"), Some(TOKEN)),
            api(r.admin, &format!("enable agent {name}"), None),
        ]
    });
    assert_eq!(out[0], "Agent was not configured on this server, cannot enable.\n");
    assert_eq!(out[1], "");
    assert_eq!(out[2], "Permission denied\n");
}

#[test]
fn set_anon_global_key_is_the_key_of_set_anon_on_without_one() {
    let out = with_rig(|r| {
        vec![
            api(r.admin, "set anon global-key 77; set anon on; show anon", Some(TOKEN)),
            api(r.admin, "set anon global-key 0", Some(TOKEN)),
        ]
    });
    assert_eq!(out[0], "Anonymized mode enabled\nKey : 77\n");
    assert_eq!(out[1], "");
}

#[test]
fn process_variables_are_set_in_experimental_mode_and_read_back() {
    let out = with_rig(|r| {
        vec![
            api(r.admin, "get var proc.greeting", Some(TOKEN)),
            api(r.admin, "set var proc.greeting fmt hi there", Some(TOKEN)),
            api(r.admin, "experimental-mode on; set var proc.greeting fmt hi there; get var proc.greeting", Some(TOKEN)),
        ]
    });
    assert_eq!(out[0], "Variable not found.\n");
    assert_eq!(out[1], "This command is restricted to experimental mode only.\n");
    assert_eq!(out[2], "proc.greeting: type=str value=<hi there>\n");
}

#[test]
fn show_stat_has_the_maxima_and_the_server_queue_maximum() {
    let stat = with_rig(|r| api(r.admin, "show stat", None));
    let header = stat.lines().next().unwrap_or_default();
    for column in ["smax", "rate_max", "qmax", "lbtot"] {
        assert!(header.split(',').any(|c| c == column), "{column} missing in {header}");
    }
}
