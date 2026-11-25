//! `EditedCtx` must forward every `Ctx` capability of the base context. A missed method
//! silently returns the trait default (found in review: `http_auth` always failed).

use uniproxy_acl::ctx::Ctx;
use uniproxy_rules::{EditedCtx, Edits};

struct Base;

impl Ctx for Base {
    fn counter(&self, name: &str, _arg: Option<&str>) -> Option<i64> {
        (name == "be_conn").then_some(7)
    }
    fn http_auth(&self, list: &str) -> Option<&str> {
        (list == "staff").then_some("alice")
    }
    fn http_auth_groups(&self, _list: &str, f: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        f(b"admins")
    }
    fn alpn(&self) -> Option<&[u8]> {
        Some(b"h2")
    }
}

#[test]
fn edited_ctx_forwards_counters_auth_and_connection_facts() {
    let edits = Edits::default();
    let e = EditedCtx::new(&Base, &edits);
    assert_eq!(e.counter("be_conn", None), Some(7));
    assert_eq!(e.http_auth("staff"), Some("alice"));
    assert!(e.http_auth_groups("staff", &mut |g| g == b"admins"));
    assert_eq!(e.alpn(), Some(&b"h2"[..]));
}
