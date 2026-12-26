//! What a visitor asks for: the options after the address of the page, and the form that it sends.

use std::borrow::Cow;

use uniproxy_core::stats_page::{Deed, Form, Told, View};

/// The longest text of `scope=` (as HAProxy).
const FIND_MAX: usize = 20;

/// The options in `rest`, what follows the address of the page. They may stand anywhere in it, and
/// what is none of them is passed over (as HAProxy).
pub fn view_of(rest: &[u8]) -> View {
    let has = |option: &[u8]| memchr::memmem::find(rest, option).is_some();
    let after = |name: &[u8]| memchr::memmem::find(rest, name).map(|at| &rest[at + name.len()..]);
    let forms = [(&b";json-schema"[..], Form::Schema), (b";json", Form::Json), (b";typed", Form::Typed), (b";csv", Form::Csv)];
    View {
        form: forms.into_iter().find(|(option, _)| has(option)).map_or(Form::Html, |(_, form)| form),
        only_up: has(b";up"),
        no_maint: has(b";no-maint"),
        no_refresh: has(b";norefresh"),
        find: after(b"scope=").and_then(find_of),
        told: after(b";st=").map(|code| Told::of(code.get(..4).and_then(|c| std::str::from_utf8(c).ok()).unwrap_or(""))),
        token: None,
    }
}

/// A part of the name of a proxy, up to the next option. `None` with any character that no such name has.
fn find_of(text: &[u8]) -> Option<String> {
    let end = text.iter().position(|b| matches!(b, b';' | b'&')).unwrap_or(text.len());
    let text = &text[..end.min(FIND_MAX)];
    let fits = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-');
    (!text.is_empty() && text.iter().all(fits)).then(|| String::from_utf8_lossy(text).into_owned())
}

/// The form of the page, filled in.
#[derive(Debug, PartialEq, Eq)]
pub struct Filled {
    /// What shows that it comes from the page.
    pub token: Option<String>,
    /// The backend, what to do, and to which servers.
    pub wish: Result<(String, Deed, Vec<String>), Told>,
}

/// Reads `s=<server>&...&b=<backend>&action=<word>&token=...` in any order. Of several backends or
/// actions the last one counts.
pub fn form_of(body: &[u8]) -> Filled {
    let (mut token, mut backend, mut deed) = (None, None, None);
    let mut servers = Vec::new();
    let mut wrong = false;
    for pair in body.split(|b| *b == b'&').filter(|p| !p.is_empty()) {
        let (name, value) = match memchr::memchr(b'=', pair) {
            Some(at) => (&pair[..at], &pair[at + 1..]),
            None => (pair, &b""[..]),
        };
        let (Some(name), Some(value)) = (decoded(name), decoded(value)) else {
            wrong = true;
            continue;
        };
        match &*name {
            "token" => token = Some(value.into_owned()),
            "b" => backend = Some(value.into_owned()),
            "s" => servers.push(value.into_owned()),
            "action" => match Deed::of(&value) {
                Some(d) => deed = Some(d),
                None => wrong = true,
            },
            _ => {}
        }
    }
    let wish = match (backend, deed) {
        _ if wrong => Err(Told::Wrong),
        (Some(backend), Some(deed)) if !servers.is_empty() => Ok((backend, deed, servers)),
        _ => Err(Told::Nothing),
    };
    Filled { token, wish }
}

/// `+` and `%XX` of a form. `None`: it is no text.
fn decoded(text: &[u8]) -> Option<Cow<'_, str>> {
    if !text.iter().any(|b| matches!(b, b'+' | b'%')) {
        return std::str::from_utf8(text).ok().map(Cow::Borrowed);
    }
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let [first, tail @ ..] = rest {
        rest = tail;
        match (first, tail) {
            (b'+', _) => out.push(b' '),
            (b'%', [high, low, after @ ..]) => {
                out.push((hex(*high)? * 16 + hex(*low)?) as u8);
                rest = after;
            }
            (b'%', _) => return None,
            (b, _) => out.push(*b),
        }
    }
    String::from_utf8(out).ok().map(Cow::Owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_options_are_those_of_haproxy() {
        assert_eq!(view_of(b""), View::default());
        for (rest, form) in [(";csv", Form::Csv), (";up;json", Form::Json), (";json-schema", Form::Schema), (";typed;norefresh", Form::Typed), (";xml", Form::Html), ("csv", Form::Html)] {
            assert_eq!(view_of(rest.as_bytes()).form, form, "{rest}");
        }
        let v = view_of(b";up;no-maint;norefresh;st=PART;scope=api-1.x;csv");
        assert!(v.only_up && v.no_maint && v.no_refresh && v.form == Form::Csv);
        assert_eq!((v.told, v.find.as_deref()), (Some(Told::Partly), Some("api-1.x")));
        // As the browser sends the field of the page.
        assert_eq!(view_of(b"=&scope=api&x=1").find.as_deref(), Some("api"));
    }

    #[test]
    fn what_comes_back_on_the_page_is_a_plain_word() {
        for rest in ["scope=<b>", "scope=%3Cb%3E", "scope=", "scope=a b", "scope=\"x"] {
            assert_eq!(view_of(rest.as_bytes()).find, None, "{rest}");
        }
        assert_eq!(view_of(b"scope=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").find.map(|f| f.len()), Some(FIND_MAX));
        for rest in [&b";st=<b>x"[..], b";st=", b";st=DO", b";st=\xff\xff\xff\xff"] {
            assert_eq!(view_of(rest).told, Some(Told::Unknown));
        }
    }

    #[test]
    fn a_form_is_read_in_any_order() {
        let filled = form_of(b"s=web1&s=10.0.0.1%3A80&action=drain&b=api+x&token=abc");
        assert_eq!(filled.token.as_deref(), Some("abc"));
        assert_eq!(filled.wish, Ok(("api x".into(), Deed::Drain, vec!["web1".into(), "10.0.0.1:80".into()])));
        assert_eq!(form_of(b"b=a&action=maint&b=c&action=ready&s=x").wish, Ok(("c".into(), Deed::Ready, vec!["x".into()])));
    }

    #[test]
    fn half_a_form_changes_nothing() {
        for body in ["", "&&&", "b=api&action=drain", "s=web1&action=drain", "s=web1&b=api", "x"] {
            assert_eq!(form_of(body.as_bytes()).wish, Err(Told::Nothing), "{body}");
        }
        for body in [&b"s=web1&b=api&action=reboot"[..], b"s=web1&b=api&action=", b"s=%zz&b=api&action=drain", b"s=%f&b=api&action=drain", b"s=\xff&b=api&action=drain", b"s=%ff&b=api&action=drain"] {
            assert_eq!(form_of(body).wish, Err(Told::Wrong), "{}", String::from_utf8_lossy(body));
        }
    }

    /// Each byte that is not a letter or a digit as `%XX`.
    fn encoded(text: &str) -> String {
        text.bytes().map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
    }

    proptest::proptest! {
        /// As the fuzz target `stats_ask`: a form is read as one that is written from what was read.
        #[test]
        fn what_was_read_can_be_written_and_read_again(data in "(s=[a%2F+é]{0,4}&|b=[a%]{0,3}&|action=(drain|ready|x)&|token=[a+%4]{0,4}&|[&=%s]){0,8}") {
            let filled = form_of(data.as_bytes());
            if let Ok((backend, deed, servers)) = &filled.wish {
                let mut again: String = servers.iter().map(|s| format!("s={}&", encoded(s))).collect();
                again += &format!("b={}&action={}", encoded(backend), deed.word());
                if let Some(token) = &filled.token {
                    again += &format!("&token={}", encoded(token));
                }
                assert_eq!(form_of(again.as_bytes()), filled);
            }
        }
    }
}
