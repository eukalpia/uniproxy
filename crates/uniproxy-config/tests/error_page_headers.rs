//! Headers of a page that the proxy builds (`errors: {<code>: {text, content_type, headers}}`):
//! the proxy writes the length, the type and the connection of a response itself, so a page may
//! not name them.

use uniproxy_config::from_yaml;

fn page(header: &str) -> String {
    format!(
        "sites:\n  a.com:\n    to: a:1\n    errors:\n      503:\n        text: down\n        content_type: text/plain\n        headers: {{{header}: x}}\n"
    )
}

#[test]
fn a_page_may_name_its_own_headers() {
    let c = from_yaml(&page("x-page"), "t.yaml").unwrap();
    assert_eq!(c.sites[0].errors.len(), 1);
}

#[test]
fn the_length_type_transfer_and_connection_of_a_page_are_refused_with_a_hint() {
    for name in ["content-length", "Transfer-Encoding", "content-type", "connection"] {
        let err = from_yaml(&page(name), "t.yaml").expect_err(name);
        let text = format!("{err:?}");
        assert!(text.contains(name), "{text}");
        assert!(text.contains("ставит прокси"), "{text}");
    }
}
