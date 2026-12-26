//! `track` of a server line: whose state it takes, in its own backend and in another.

use crate::common;
use common::*;
use uniproxy_config::model::*;

fn two_backends(web: &str, api: &str) -> String {
    format!(
        "frontend f\n    bind :80\n    mode http\n    use_backend api if {{ path_beg /api }}\n    default_backend web\n\
         backend web\n    mode http\n{web}backend api\n    mode http\n{api}"
    )
}

#[test]
fn a_server_takes_the_state_of_one_in_its_backend_or_in_another() {
    let src = two_backends(
        "    server w1 10.0.0.1:80 check\n    server w2 10.0.0.2:80 track w1\n    server w3 10.0.0.3:80\n",
        "    server a1 10.0.0.1:81 track web/w1\n    server a2 10.0.0.4:81 track api/a1\n",
    );
    let (cfg, _) = ok(&src);
    let of = |route: &str| {
        let r = cfg.sites.iter().flat_map(|s| &s.routes).find(|r| r.name.as_ref().is_some_and(|n| n.name == route)).unwrap();
        let Action::Proxy(p) = &r.action else { panic!("{route}") };
        p.backends.iter().map(|b| (b.name.clone(), b.track.as_ref().map(|t| (t.route.clone(), t.server.clone())))).collect::<Vec<_>>()
    };
    let some = |s: &str| Some(s.to_string());
    assert_eq!(of("web"), [(some("w1"), None), (None, Some((None, "w1".into()))), (None, None)]);
    assert_eq!(of("api"), [(some("a1"), Some((some("web"), "w1".into()))), (None, Some((None, "a1".into())))]);
}

#[test]
fn what_cannot_be_tracked_is_an_error_with_its_line() {
    let web = "    server w1 10.0.0.1:80 check\n";
    let d = fail(&two_backends(web, "    server a1 10.0.0.1:81 track web/w1 check\n"));
    assert!(has_error(&d, 11, "track"), "{d:#?}");
    let d = fail(&two_backends(web, "    server a1 10.0.0.1:81 track nowhere/w1\n"));
    assert!(has_error(&d, 11, "бэкенд \"nowhere\""), "{d:#?}");
    let d = fail(&two_backends(web, "    server a1 10.0.0.1:81 track web/w9\n"));
    assert!(!d.is_empty(), "{d:#?}");
    let d = fail(&two_backends(web, "    server a1 10.0.0.1:81 track\n"));
    assert!(has_error(&d, 11, "track"), "{d:#?}");
    let d = fail("listen t\n    bind :90\n    mode tcp\n    server a 10.0.0.1:81\n    server b 10.0.0.2:81 track nowhere/a\n");
    assert!(has_error(&d, 5, "бэкенд \"nowhere\""), "{d:#?}");
}

/// Servers of TCP and of HTTP may track one another. A listener has a name only if somebody tracks one of its own.
#[test]
fn servers_of_tcp_are_tracked_and_track() {
    let src = |track: &str| {
        two_backends("    server w1 10.0.0.1:80 check\n", &format!("    server a1 10.0.0.1:81{track}\n"))
            + "listen t\n    bind :90\n    mode tcp\n    server s1 10.0.0.1:90 track web/w1\n    server s2 10.0.0.2:90 track s1\n"
    };
    let (cfg, _) = ok(&src(" track t/s2"));
    assert_eq!(cfg.tcp[0].name.as_deref(), Some("t"));
    let of: Vec<_> = cfg.tcp[0].pool.backends.iter().map(|b| b.track.as_ref().map(|t| (t.route.as_deref(), t.server.as_str()))).collect();
    assert_eq!(of, [Some((Some("web"), "w1")), Some((None, "s1"))]);
    let api = cfg.sites.iter().flat_map(|s| &s.routes).filter_map(|r| r.action.proxy()).find_map(|p| p.backends[0].track.as_ref()).unwrap();
    assert_eq!((api.route.as_deref(), api.server.as_str()), (Some("t"), "s2"));

    let plain = "listen t\n    bind :90\n    mode tcp\n    server s1 10.0.0.1:90 check\n";
    assert_eq!(ok(plain).0.tcp[0].name, None);
}
