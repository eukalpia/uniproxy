#![no_main]

//! `stats_ask`: what a visitor sends to the statistics page, the options after its address and the
//! filled-in form. Nothing of the options comes back but plain words, and a form is read as one that
//! is written anew from what was read.

use libfuzzer_sys::fuzz_target;
use uniproxy_http::stats_page::ask::{form_of, view_of};

/// Each byte that is not a letter or a digit as `%XX`.
fn encoded(text: &str) -> String {
    text.bytes().map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

fuzz_target!(|data: &[u8]| {
    let view = view_of(data);
    assert!(view.token.is_none(), "an address never brings a token");
    if let Some(find) = &view.find {
        assert!((1..=20).contains(&find.len()));
        assert!(find.bytes().all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b)));
    }

    let filled = form_of(data);
    if let Ok((backend, deed, servers)) = &filled.wish {
        assert!(!servers.is_empty() && servers.len() <= data.len());
        let mut again: String = servers.iter().map(|s| format!("s={}&", encoded(s))).collect();
        again += &format!("b={}&action={}", encoded(backend), deed.word());
        if let Some(token) = &filled.token {
            again += &format!("&token={}", encoded(token));
        }
        assert_eq!(form_of(again.as_bytes()), filled);
    }
});
