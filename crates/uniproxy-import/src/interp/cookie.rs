//! The `cookie` and `dynamic-cookie-key` directives of a backend, and the server cookie value.
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::time;
use std::time::Duration;
use uniproxy_config::model::{CookieMode, CookiePersist};

pub(super) fn valid_cookie_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub(super) fn cookie(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(name) = args.first() else {
        cx.diags.error(line, "cookie: нужно имя cookie");
        return;
    };
    if !valid_cookie_name(&name.text) {
        cx.diags.error(line, format!("cookie: имя \"{}\" недопустимо: буквы, цифры, _, - и . до 64 символов", name.text));
        return;
    }
    let mut c = CookiePersist {
        name: name.text.clone(),
        mode: CookieMode::Rewrite,
        preserve: false,
        indirect: false,
        nocache: false,
        httponly: false,
        secure: false,
        domains: Vec::new(),
        attrs: Vec::new(),
        postonly: false,
        maxidle: None,
        maxlife: None,
        dynamic_cookie_key: None,
    };
    let mut dynamic = false;
    let mut mode = None;
    let mut i = 1;
    while i < args.len() {
        let opt = args[i].text.as_str();
        i += 1;
        match opt {
            "insert" => mode = Some(CookieMode::Insert),
            "rewrite" => mode = Some(CookieMode::Rewrite),
            "prefix" => mode = Some(CookieMode::Prefix),
            "indirect" => c.indirect = true,
            "nocache" => c.nocache = true,
            "preserve" => c.preserve = true,
            "httponly" => c.httponly = true,
            "secure" => c.secure = true,
            "dynamic" => dynamic = true,
            "domain" | "maxidle" | "maxlife" => {
                let Some(v) = args.get(i) else {
                    cx.diags.error(line, format!("cookie {opt}: нужно значение"));
                    return;
                };
                i += 1;
                if !cookie_value(&mut c, opt, &v.text, line, cx) {
                    return;
                }
            }
            "postonly" => c.postonly = true,
            "attr" => {
                let Some(v) = args.get(i) else {
                    cx.diags.error(line, "cookie attr: нужно значение");
                    return;
                };
                i += 1;
                if v.text.is_empty() || v.text.contains(';') || v.text.chars().any(|ch| ch.is_control()) {
                    cx.diags.error(line, format!("cookie attr \"{}\": без управляющих символов и ;", v.text));
                    return;
                }
                c.attrs.push(v.text.clone());
            }
            other => {
                cx.diags.error(line, format!("cookie: параметр \"{other}\" не переносится"));
                return;
            }
        }
    }
    match mode {
        Some(m) => c.mode = m,
        // HAProxy only reads such a cookie, which the application sets to the server's id itself.
        // Rewriting it gives the same as long as the application does so.
        None => cx.diags.warn(line, "cookie без insert, rewrite и prefix переносится как rewrite: значение, которое ставит приложение, заменяется именем сервера"),
    }
    if c.preserve && c.mode != CookieMode::Insert {
        cx.diags.error(line, "cookie preserve имеет смысл только с insert");
        return;
    }
    p.persist.cookie_dynamic = dynamic.then_some(line);
    p.persist.cookie = Some((c, line));
}

fn cookie_value(c: &mut CookiePersist, opt: &str, value: &str, line: usize, cx: &mut Ctx<'_>) -> bool {
    match opt {
        "domain" => {
            if value.is_empty() || value.contains(|ch: char| ch.is_whitespace() || ch == ';') {
                cx.diags.error(line, format!("cookie domain \"{value}\" недопустим"));
                return false;
            }
            c.domains.push(value.to_string());
        }
        _ => {
            // HAProxy parses bare numbers for `maxidle` and `maxlife` as seconds (TIME_UNIT_S).
            let parsed = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                time::parse_ms(&format!("{value}s"))
            } else {
                time::parse_ms(value)
            };
            match parsed {
                Ok(ms) => {
                    let d = Duration::from_millis(ms);
                    if opt == "maxidle" {
                        c.maxidle = Some(d);
                    } else {
                        c.maxlife = Some(d);
                    }
                }
                Err(e) => {
                    cx.diags.error(line, format!("cookie {opt}: {e}"));
                    return false;
                }
            }
        }
    }
    true
}

pub(super) fn dynamic_cookie_key(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [key] if !key.text.is_empty() => p.persist.cookie_key = Some((key.text.clone(), line)),
        _ => cx.diags.error(line, "dynamic-cookie-key: нужен один непустой ключ"),
    }
}
